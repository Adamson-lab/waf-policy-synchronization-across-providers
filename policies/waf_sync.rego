package waf.sync

import rego.v1

default allow_policy := false

allow_policy if {
	input.provider in {"aws-waf", "azure-waf", "gcp-armor"}
	input.mode in {"BLOCK", "COUNT", "CHALLENGE"}
	input.category in {"SQLI", "XSS", "BOT_CONTROL", "RATE_LIMIT"}
	input.priority >= 1
	input.priority <= 10000
	input.sensitivity >= 1
	input.sensitivity <= 5
	is_boolean(input.log_payloads)
	is_boolean(input.sync_enabled)
}
