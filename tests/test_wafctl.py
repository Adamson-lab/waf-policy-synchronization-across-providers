from pathlib import Path
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ledger.waf_chain import WafAuditLedger
from scripts.doctor import run_doctor
from wafctl.cli import (
    compile_waf_rules,
    evaluate_waf_posture,
    parse_waf_yaml,
    run_validate,
    validate_waf_rule,
)


class TestWafPolicySync(unittest.TestCase):
    def test_validate_and_reject_invalid_rules(self) -> None:
        valid = {
            "policy_id": "waf-test-001",
            "provider": "aws-waf",
            "priority": 150,
            "mode": "BLOCK",
            "category": "SQLI",
            "sensitivity": 5,
            "log_payloads": True,
            "sync_enabled": True,
            "owner_team": "appsec",
        }
        ok, errs = validate_waf_rule(valid)
        self.assertTrue(ok, errs)
        self.assertEqual(
            evaluate_waf_posture(valid),
            ["sync_enabled", "payload_logging", "high_sensitivity"],
        )

        bad = {
            "policy_id": "x",
            "provider": "cloudflare",
            "priority": 99999,
            "mode": "ALLOW",
            "category": "UNKNOWN",
            "sensitivity": 9,
            "log_payloads": "yes",
            "sync_enabled": 0,
            "owner_team": "a",
        }
        bad_ok, bad_errs = validate_waf_rule(bad)
        self.assertFalse(bad_ok)
        self.assertGreaterEqual(len(bad_errs), 7)

    def test_compile_and_waf_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "waf-rules").mkdir()
            (root / "waf-rules" / "sample-waf.yaml").write_text(
                "policy_id: waf-sample-001\n"
                "provider: azure-waf\n"
                "priority: 250\n"
                "mode: BLOCK\n"
                "category: XSS\n"
                "sensitivity: 4\n"
                "log_payloads: true\n"
                "sync_enabled: true\n"
                "owner_team: edge-sec\n",
                encoding="utf-8",
            )
            summary = compile_waf_rules(root)
            self.assertEqual(summary["compiled_count"], 1)
            self.assertTrue(summary["chain_valid"])
            self.assertTrue((root / summary["rules"][0]["rule_json"]).exists())
            self.assertTrue((root / summary["matrix_csv"]).exists())

    def test_doctor_and_validate_on_repo(self) -> None:
        root = Path(__file__).resolve().parents[1]
        self.assertEqual(run_doctor(root), 0)
        self.assertEqual(run_validate(root), 0)

    def test_yaml_parser_and_ledger_tamper_detection(self) -> None:
        parsed = parse_waf_yaml("sync_enabled: true\npriority: 100\nprovider: aws-waf\n")
        self.assertEqual(parsed, {"sync_enabled": True, "priority": 100, "provider": "aws-waf"})

        ledger = WafAuditLedger()
        ledger.append("add_policy", {"policy_id": "p1"})
        ledger.append("compile_policy", {"policy_id": "p2"})
        self.assertTrue(ledger.verify()[0])

        # Mutate first entry hash to verify chain tamper detection.
        ledger._entries[0] = ledger._entries[0].__class__(
            seq=1,
            prev_hash="0" * 64,
            operation="add_policy",
            payload_json='{"policy_id":"p1"}',
            entry_hash="a" * 64,
        )
        ok, _ = ledger.verify()
        self.assertFalse(ok)

    def test_bench_waf_validation(self) -> None:
        sample = {
            "policy_id": "waf-bench-001",
            "provider": "gcp-armor",
            "priority": 300,
            "mode": "CHALLENGE",
            "category": "BOT_CONTROL",
            "sensitivity": 3,
            "log_payloads": False,
            "sync_enabled": True,
            "owner_team": "platform-sec",
        }
        iters = 2000
        t0 = time.perf_counter()
        for _ in range(iters):
            ok, _ = validate_waf_rule(sample)
            self.assertTrue(ok)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        print(f"BENCH validate_waf_rule ({iters} ops): {elapsed_ms:.2f} ms ({(elapsed_ms / iters) * 1000:.2f} us/op)")


if __name__ == "__main__":
    unittest.main()
