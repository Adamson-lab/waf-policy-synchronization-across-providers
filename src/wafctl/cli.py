import argparse
import csv
import json
from pathlib import Path
import sys
from typing import Any

from ledger.waf_chain import WafAuditLedger

ALLOWED_PROVIDERS = {"aws-waf", "azure-waf", "gcp-armor"}
ALLOWED_MODES = {"BLOCK", "COUNT", "CHALLENGE"}
ALLOWED_CATEGORIES = {"SQLI", "XSS", "BOT_CONTROL", "RATE_LIMIT"}
REQUIRED_KEYS = {
    "policy_id",
    "provider",
    "priority",
    "mode",
    "category",
    "sensitivity",
    "log_payloads",
    "sync_enabled",
    "owner_team",
}


def parse_waf_yaml(text: str) -> dict[str, Any]:
    parsed: dict[str, Any] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip()
        val = v.strip().strip('"').strip("'")
        if val.lower() == "true":
            parsed[key] = True
        elif val.lower() == "false":
            parsed[key] = False
        else:
            try:
                parsed[key] = int(val)
            except ValueError:
                parsed[key] = val
    return parsed


def validate_waf_rule(rule: dict[str, Any]) -> tuple[bool, list[str]]:
    errors: list[str] = []
    missing = sorted(REQUIRED_KEYS - set(rule.keys()))
    if missing:
        errors.append(f"missing required keys: {', '.join(missing)}")
        return False, errors

    extra = sorted(set(rule.keys()) - REQUIRED_KEYS)
    if extra:
        errors.append(f"unexpected keys: {', '.join(extra)}")

    if len(str(rule["policy_id"])) < 4:
        errors.append("policy_id must be at least 4 characters")

    provider = str(rule["provider"])
    if provider not in ALLOWED_PROVIDERS:
        errors.append(f"unsupported provider: {provider}")

    prio = rule["priority"]
    if type(prio) is not int or prio < 1 or prio > 10000:
        errors.append("priority must be an integer between 1 and 10000")

    mode = str(rule["mode"])
    if mode not in ALLOWED_MODES:
        errors.append(f"unsupported mode: {mode}")

    cat = str(rule["category"])
    if cat not in ALLOWED_CATEGORIES:
        errors.append(f"unsupported category: {cat}")

    sens = rule["sensitivity"]
    if type(sens) is not int or sens < 1 or sens > 5:
        errors.append("sensitivity must be an integer between 1 and 5")

    for flag_key in ("log_payloads", "sync_enabled"):
        if type(rule[flag_key]) is not bool:
            errors.append(f"{flag_key} must be a boolean")

    if len(str(rule["owner_team"])) < 2:
        errors.append("owner_team must be at least 2 characters")

    return (len(errors) == 0), errors


def evaluate_waf_posture(rule: dict[str, Any]) -> list[str]:
    tags: list[str] = []
    if rule.get("sync_enabled") is True:
        tags.append("sync_enabled")
    else:
        tags.append("sync_paused")
    if rule.get("log_payloads") is True:
        tags.append("payload_logging")
    sens = rule.get("sensitivity", 0)
    if type(sens) is int and sens >= 4:
        tags.append("high_sensitivity")
    return tags


def load_waf_rules(rule_dir: Path) -> list[tuple[str, dict[str, Any]]]:
    items: list[tuple[str, dict[str, Any]]] = []
    for p in sorted(rule_dir.glob("*.yaml")):
        items.append((p.stem, parse_waf_yaml(p.read_text(encoding="utf-8"))))
    return items


def compile_waf_rules(root: Path) -> dict[str, Any]:
    rule_dir = root / "waf-rules"
    gen_dir = root / "generated"
    unified_dir = gen_dir / "unified-reports"
    unified_dir.mkdir(parents=True, exist_ok=True)

    items = load_waf_rules(rule_dir)
    if not items:
        raise ValueError("no WAF rule YAML files found in waf-rules/")

    for name, rule in items:
        ok, errs = validate_waf_rule(rule)
        if not ok:
            raise ValueError(f"WAF rule {name} invalid: {'; '.join(errs)}")

    ledger = WafAuditLedger()
    compiled: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []

    for name, rule in items:
        provider = rule["provider"]
        prov_dir = gen_dir / provider
        prov_dir.mkdir(parents=True, exist_ok=True)

        posture = evaluate_waf_posture(rule)
        payload = {
            "policy_id": rule["policy_id"],
            "provider": rule["provider"],
            "priority": rule["priority"],
            "mode": rule["mode"],
            "category": rule["category"],
            "sensitivity": rule["sensitivity"],
            "log_payloads": rule["log_payloads"],
            "sync_enabled": rule["sync_enabled"],
            "owner_team": rule["owner_team"],
            "posture_tags": posture,
        }
        rows.append(payload)

        out_path = prov_dir / f"{name}.json"
        out_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        entry = ledger.append("compiled_waf_rule", payload)
        compiled.append({
            "name": name,
            "rule_json": str(out_path.relative_to(root)),
            "posture_tags": posture,
            "hash": entry.entry_hash,
        })

    csv_path = unified_dir / "waf-sync-matrix.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "policy_id",
            "provider",
            "priority",
            "mode",
            "category",
            "sensitivity",
            "log_payloads",
            "sync_enabled",
            "owner_team",
            "posture_tags",
        ])
        for row in rows:
            writer.writerow([
                row["policy_id"],
                row["provider"],
                row["priority"],
                row["mode"],
                row["category"],
                row["sensitivity"],
                row["log_payloads"],
                row["sync_enabled"],
                row["owner_team"],
                "|".join(row["posture_tags"]),
            ])

    chain_ok, _ = ledger.verify()
    return {
        "compiled_count": len(compiled),
        "chain_valid": chain_ok,
        "matrix_csv": str(csv_path.relative_to(root)),
        "rules": compiled,
    }


def run_validate(root: Path) -> int:
    items = load_waf_rules(root / "waf-rules")
    if not items:
        print("x no WAF rule YAML files found in waf-rules/")
        return 1
    failed = 0
    for name, rule in items:
        ok, errs = validate_waf_rule(rule)
        if ok:
            posture = evaluate_waf_posture(rule)
            tag_str = ",".join(posture)
            print(
                f"ok {name}: {rule['policy_id']} provider={rule['provider']} prio={rule['priority']} "
                f"mode={rule['mode']} cat={rule['category']} sens={rule['sensitivity']} posture={tag_str}"
            )
        else:
            failed += 1
            print(f"x {name}: {'; '.join(errs)}")
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="wafctl")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate")
    sub.add_parser("compile")
    args = parser.parse_args(argv)

    root = Path(__file__).resolve().parents[2]
    if args.cmd == "validate":
        return run_validate(root)
    if args.cmd == "compile":
        try:
            summary = compile_waf_rules(root)
        except ValueError as exc:
            print(f"x {exc}")
            return 1
        print(json.dumps(summary, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
