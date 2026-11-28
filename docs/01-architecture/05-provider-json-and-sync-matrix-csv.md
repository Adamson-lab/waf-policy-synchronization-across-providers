# Provider JSON and Sync Matrix CSV Outputs

Shows how `compile_waf_rules` writes `generated/<provider>/*.json` and `generated/unified-reports/waf-sync-matrix.csv`.

## Reference

- WAF rule manifests live in `waf-rules/*.yaml` and follow `schema/waf_policy_rule.schema.json`.
- Defaults live in `config/waf_sync_defaults.json`.
- Run `PYTHONPATH=src python3 -m wafctl.cli validate` and `python3 -m unittest discover -s tests -p "test_*.py" -v` after changes.
