# AWS WAF Adapter Overview

Documents `providers/aws-waf/adapter.yaml` and `generated/aws-waf/` outputs.

## Reference

- WAF rule manifests live in `waf-rules/*.yaml` and follow `schema/waf_policy_rule.schema.json`.
- Defaults live in `config/waf_sync_defaults.json`.
- Run `PYTHONPATH=src python3 -m wafctl.cli validate` and `python3 -m unittest discover -s tests -p "test_*.py" -v` after changes.
