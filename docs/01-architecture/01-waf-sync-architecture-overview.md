# WAF Sync Architecture Overview

Explains how `waf-rules/*.yaml` across `aws-waf`, `azure-waf`, and `gcp-armor` are validated, evaluated, and compiled into JSON and CSV outputs.

## Reference

- WAF rule manifests live in `waf-rules/*.yaml` and follow `schema/waf_policy_rule.schema.json`.
- Defaults live in `config/waf_sync_defaults.json`.
- Run `PYTHONPATH=src python3 -m wafctl.cli validate` and `python3 -m unittest discover -s tests -p "test_*.py" -v` after changes.
