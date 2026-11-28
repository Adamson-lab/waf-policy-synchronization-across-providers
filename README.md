# WAF Policy Synchronization Across Providers

Multi-cloud WAF policy rule validation across AWS WAF (`aws-waf`), Azure WAF (`azure-waf`), and GCP Cloud Armor (`gcp-armor`), mitigation mode (`BLOCK`, `COUNT`, `CHALLENGE`), category (`SQLI`, `XSS`, `BOT_CONTROL`, `RATE_LIMIT`), priority (`1..10000`) and sensitivity (`1..5`) validation, posture tag evaluation, Rego policy rules, Terraform module skeletons, SHA-256 audit chaining, and deterministic JSON and CSV compilation.

Built and tested on Python 3.11+ (3.12 in container).

## 1. Executive summary

Keeping WAF rules consistent across AWS WAF, Azure WAF, and GCP Cloud Armor is difficult when each provider uses different consoles, action names, and schema conventions. This repository defines normalized WAF rules in `waf-rules/*.yaml`, validates provider, mode, category, priority, sensitivity, and boolean flags via `wafctl`, and compiles provider-scoped JSON files plus `generated/unified-reports/waf-sync-matrix.csv`.

It separates WAF rule validation, posture evaluation, and artifact compilation from live cloud WAF APIs so engineers can test and review policy changes locally without cloud credentials.

## 2. Business context

| Item | Statement |
| --- | --- |
| Problem | Inconsistent WAF rule definitions, priorities, and modes across AWS WAF, Azure WAF, and GCP Cloud Armor |
| Stakeholders | Application and edge security engineers, cloud architects, platform and compliance teams |
| Drivers | Consistent multi-cloud WAF rule validation, clear posture tags, reproducible JSON and CSV matrix exports |
| Constraints | Local validation and unit tests run without cloud accounts or live WAF APIs; `terraform`/`tofu` and `opa` are optional |
| Validation scope | WAF rule validation, posture evaluation, negative tests, JSON/CSV compilation, doctor checks, and unit tests run directly in this repo |

## 3. Architecture at a glance

### WAF Policy Sync Topology

```mermaid
flowchart TB
    subgraph SourceRules["Canonical WAF Policy Rules"]
        Rules["waf-rules/*.yaml"]
        CLI["wafctl.cli"]
        Ledger["WafAuditLedger"]
        Rules --> CLI
        CLI --> Ledger
    end

    subgraph Providers["Target Cloud WAF Providers"]
        AWS["aws-waf (generated/aws-waf/)"]
        Azure["azure-waf (generated/azure-waf/)"]
        GCP["gcp-armor (generated/gcp-armor/)"]
        CLI --> AWS
        CLI --> Azure
        CLI --> GCP
    end

    subgraph Matrix["Unified Reporting"]
        Csv["generated/unified-reports/waf-sync-matrix.csv"]
        CLI --> Csv
    end
```

### Rule Validation and Compilation Sequence

```mermaid
sequenceDiagram
    autonumber
    participant Eng as Engineer or CI
    participant CLI as wafctl.cli
    participant Ledger as WafAuditLedger
    participant Gen as generated/

    Eng->>CLI: validate waf-rules/*.yaml
    alt Invalid provider, mode, category, priority, sensitivity, or booleans
        CLI-->>Eng: exit 1 with validation errors
    else Valid multi-cloud WAF rules
        CLI->>Gen: write sorted provider JSON & waf-sync-matrix.csv
        CLI->>Ledger: append(compiled_waf_rule)
        Ledger-->>CLI: verified entry_hash
        CLI-->>Eng: exit 0 with compilation summary
    end
```

### WAF Rule Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Authored
    Authored --> Validated: validate_waf_rule() ok
    Authored --> Rejected: schema or bounds check fails
    Validated --> Compiled: compile_waf_rules() writes JSON & CSV
    Compiled --> Audited: WafAuditLedger.verify() ok
    Rejected --> [*]
    Audited --> [*]
```

### WAF Compilation Pipeline

```mermaid
flowchart LR
    Yaml["waf-rules/*.yaml"] --> Parser["parse_waf_yaml"]
    Parser --> Validator["validate_waf_rule"]
    Validator --> Posture["evaluate_waf_posture"]
    Posture --> Compiler["compile_waf_rules"]
    Compiler --> ProvJson["generated/<provider>/*.json"]
    Compiler --> Csv["generated/unified-reports/waf-sync-matrix.csv"]
    Compiler --> Ledger["WafAuditLedger"]
```

### Governance and IaC Boundaries

```mermaid
flowchart TB
    subgraph GovernancePlane["Config, Schema, and Policy"]
        Cfg["config/waf_sync_defaults.json"]
        Schema["schema/waf_policy_rule.schema.json"]
        Doc["scripts/doctor.py"]
        Rego["policies/waf_sync.rego"]
    end

    subgraph TerraformPlane["Terraform Modules and Stack"]
        M1["infra/modules/aws-waf-sync"]
        M2["infra/modules/azure-waf-sync"]
        M3["infra/modules/gcp-armor-sync"]
        M4["infra/modules/sync-audit-lake"]
        Stack["infra/stacks/multi-cloud-waf-sync"]
        M1 --> Stack
        M2 --> Stack
        M3 --> Stack
        M4 --> Stack
    end

    Doc --> Cfg
    Doc --> Schema
    Rego -.->|"Policy rule reference"| M1
```

All 40 Mermaid diagram sources (5 core diagrams plus 35 additional diagrams) are stored under `diagrams/` (`diagrams/core/`, `diagrams/provider-sync/`, `diagrams/rule-evaluation/`, and `diagrams/governance-and-ledger/`).

## 4. Key design decisions

| Decision | Choice | Rejected alternative |
| --- | --- | --- |
| Rule source format | Normalized YAML rule files under `waf-rules/*.yaml` | Separate provider-specific JSON files maintained by hand |
| Posture tagging | Derive `sync_enabled`/`sync_paused`, `payload_logging`, and `high_sensitivity` (`>= 4`) | Manual tag entry per rule |
| Dual output format | Write per-rule `.json` files by provider plus `generated/unified-reports/waf-sync-matrix.csv` | JSON-only or CSV-only output |
| Integrity tracking | Append SHA-256 chained entries via `WafAuditLedger` | Unchained compilation without tamper verification |

## 5. Scope

- In scope: YAML WAF rule parsing, schema/provider/mode/category/priority/sensitivity/boolean validation, posture tag evaluation, negative tests, provider JSON and `waf-sync-matrix.csv` compilation, SHA-256 audit ledger verification, provider adapter metadata under `providers/`, sync template under `sync-templates/`, Rego policy file, Terraform module/stack skeletons, 40 Mermaid diagram files under `diagrams/`, and 48 Markdown files under `docs/`.
- Out of scope: live AWS WAF, Azure WAF, or GCP Cloud Armor API calls, live rule deployment, or automated production Terraform apply.
- Assumptions: `waf-rules/*.yaml` files use flat `key: value` lines and conform to `schema/waf_policy_rule.schema.json`.

## 6. Technology stack and why

| Component | Choice | Why |
| --- | --- | --- |
| Validator and compiler | Python 3.11+ (`wafctl`) | Uses Python standard library (`csv`, `json`, `hashlib`, `unittest`) with zero required third-party packages |
| Policy rules | Open Policy Agent Rego (`policies/waf_sync.rego`) | Expresses WAF sync validation rules alongside code |
| IaC and templates | Terraform HCL (`infra/*`) and JSON template (`sync-templates/*`) | Organizes AWS, Azure, GCP, and audit lake modules cleanly |
| Diagrams and docs | 40 Mermaid `.mmd` files and 48 Markdown files under `docs/` | Documents architecture, ADRs, operations, security, provider adapters, rule categories, drift/sync, and testing in depth |

## 7. Quick start (no cloud accounts or live WAF APIs needed)

```bash
git clone https://github.com/Adamson-lab/waf-policy-synchronization-across-providers && cd waf-policy-synchronization-across-providers
PYTHONPATH=src python3 -m wafctl.cli validate
PYTHONPATH=src python3 -m wafctl.cli compile
python3 scripts/doctor.py
python3 -m unittest discover -s tests -p "test_*.py" -v
```

Optional tooling: `terraform`/`tofu` and `opa` are not required to run the commands above.

## 8. Repository map

| Path | Content |
| --- | --- |
| `waf-rules/` | Normalized multi-cloud WAF policy rules (`*.yaml`) |
| `providers/`, `sync-templates/` | Adapter metadata (`aws-waf`, `azure-waf`, `gcp-armor`) and policy binding template |
| `schema/`, `config/` | WAF policy rule JSON Schema and defaults (`waf_sync_defaults.json`) |
| `src/wafctl/` | YAML parser, rule validator, posture evaluator, and JSON/CSV compiler |
| `ledger/` | SHA-256 hash-chained audit log (`WafAuditLedger`) |
| `generated/` | Compiled `.json` rules by provider and `unified-reports/waf-sync-matrix.csv` |
| `infra/modules/`, `infra/stacks/` | Terraform modules for AWS WAF, Azure WAF, GCP Cloud Armor, audit lake, and stack |
| `policies/` | Rego policy rules (`policies/waf_sync.rego`) |
| `scripts/` | Doctor check (`scripts/doctor.py`) and evidence collector (`scripts/collect_evidence.py`) |
| `diagrams/`, `docs/` | 40 Mermaid `.mmd` diagrams across 4 subdirs and 48 docs across 8 subdirs |
| `tests/`, `benchmarks/` | Unit, negative validation, ledger tamper, determinism, and benchmark tests |

## 9. Non-functional targets

| Quality | Target | Evidence |
| --- | --- | --- |
| Schema and bounds safety | Reject invalid providers, modes, categories, out-of-range priority/sensitivity values, or non-boolean flags | `test_validate_and_reject_invalid_rules` |
| Posture evaluation | Derive `sync_enabled`/`sync_paused`, `payload_logging`, and `high_sensitivity` consistently | `test_validate_and_reject_invalid_rules` and `test_compile_and_waf_ledger` |
| Tamper detection | Mutating a chained entry fails `verify()` | `test_yaml_parser_and_ledger_tamper_detection` |
| Zero cloud dependency at test time | Full test suite runs locally without cloud accounts or live WAF APIs | `python3 -m unittest discover -s tests -p "test_*.py" -v` |

## 10. Cost, security, operations, testing

- Architecture docs: `docs/01-architecture/`
- Architecture decision records: `docs/02-adr/`
- Operations runbooks: `docs/03-operations/`
- Security and threat model docs: `docs/04-security/`
- Provider WAF adapters docs: `docs/05-provider-waf-adapters/`
- SQLI, XSS, and bot rules docs: `docs/06-sql-xss-and-bot-rules/`
- Drift detection and sync docs: `docs/07-drift-detection-and-sync/`
- Observability and testing docs: `docs/08-observability-and-testing/`

## 11. Validation status (read this)

| Check | Status | Notes |
| --- | --- | --- |
| WAF rule validation, posture evaluation, and negative cases | Tested | Verified via `PYTHONPATH=src python3 -m wafctl.cli validate` and `tests/test_wafctl.py` |
| Provider JSON and `waf-sync-matrix.csv` compilation | Tested | Verified via `PYTHONPATH=src python3 -m wafctl.cli compile` |
| Hash ledger tamper detection | Tested | Verified via `tests/test_wafctl.py` |
| Live `terraform validate` / `tofu validate` with providers | Not run here | Requires `terraform` or `tofu` binary and provider plugins |
| Live `opa eval` | Not run here | Requires `opa` binary in PATH |
| Live AWS/Azure/GCP WAF API sync | Not done | Out of scope for local validation harness |

## 12. Trade-offs and known limitations

- `parse_waf_yaml` parses flat `key: value` lines and does not parse nested YAML lists or multi-line blocks.
- `WafAuditLedger` validates entries in memory during compilation and does not persist chain state to an external store.
- `infra/modules/*` and `sync-templates/*` provide module and template skeletons without calling live cloud APIs.
- `policies/waf_sync.rego` defines Rego rules alongside the Python validator rather than invoking an external OPA binary in unit tests.

## 13. Roadmap

- Add optional `terraform` / `tofu` and `opa` checks when those binaries are installed.
- Add duplicate `policy_id` detection across `waf-rules/*.yaml`.

## 14. Contributing and contact

- See `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and `SECURITY.md`.
- Contact: `favouradamson803@gmail.com`.

## 15. License

MIT.
