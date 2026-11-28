# Comparing Source and Compiled Rules

How to review `waf-rules/*.yaml` against `generated/<provider>/*.json` and `waf-sync-matrix.csv`.

## Reference

- WAF rule manifests live in `waf-rules/*.yaml` and follow `schema/waf_policy_rule.schema.json`.
- Defaults live in `config/waf_sync_defaults.json`.
- Run `PYTHONPATH=src python3 -m wafctl.cli validate` and `python3 -m unittest discover -s tests -p "test_*.py" -v` after changes.
