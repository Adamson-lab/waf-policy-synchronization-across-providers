# Contributing

1. Add or update WAF rule manifests under `waf-rules/*.yaml`.
2. Ensure all required keys and priority/sensitivity/enum/boolean rules match `schema/waf_policy_rule.schema.json`.
3. Run `PYTHONPATH=src python3 -m wafctl.cli validate`, `PYTHONPATH=src python3 -m wafctl.cli compile`, and `python3 -m unittest discover -s tests -p "test_*.py" -v` before opening a pull request.
