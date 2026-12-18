![DetectionRuleAudit](assets/DetectionRuleAudit-SocialPreview.jpg)

# DetectionRuleAudit v0.2.1-preview

[![Unit tests](https://github.com/Ahmadmb1/DetectionRuleAudit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Ahmadmb1/DetectionRuleAudit/actions/workflows/ci.yml)

Portable, vendor-neutral detection health checker for security analysts.
**Preview — source-available for evaluation only.** Imports Elastic Security, Microsoft Sentinel, Wazuh and Splunk exports, tested on synthetic fixtures and selected documentation examples. Read-only API inventory collectors were tested with mock HTTPS responses; no live product installation has been tested.
**License:** [Evaluation License](LICENSE). Non-production testing is permitted; all other commercial or non-commercial use requires prior written permission.

**Licensing and security contact:** Ahmed Almutairi — 10ahmad@gmail.com.

## Quick start

Python 3.9+ is the intended compatibility range. Release v0.2.1-preview passed all 62 unit tests on Windows, Ubuntu 24.04 and macOS with Python 3.9 and 3.12. No third-party Python dependencies, server installation or AI service required. From the extracted directory on Windows:

```powershell
py -3 detectionruleaudit.py examples/sample_input.json --now 2026-12-18T00:00:00Z
```

On Linux/macOS use `python3` in place of `py -3`. Start with synthetic examples in an authorized test environment.

[Arabic guide](README.ar.md) · [Licensing requests](LICENSING.md) · [Security reporting](SECURITY.md) · [Contribution policy](CONTRIBUTING.md)

## Run from the extracted folder
Use python3 on Linux/macOS or py -3 on Windows.
```powershell
py -3 detectionruleaudit.py examples/elastic.ndjson --alerts examples/elastic-alerts.json --evidence examples/evidence.json --now 2026-12-18T00:00:00Z --format json --output report.json
py -3 detectionruleaudit.py examples/wazuh.json --alerts examples/wazuh-alerts.ndjson --history-start 2026-06-01T00:00:00Z --now 2026-12-18T00:00:00Z
py -3 detectionruleaudit.py examples/sentinel.json --alerts examples/alerts.csv --now 2026-12-18T00:00:00Z
py -3 detectionruleaudit.py examples/splunk.csv
py -3 -m unittest -v
```
All bundled examples are synthetic. In the Wazuh example, rule 102 has no observed alerts in an explicitly complete test history. This is a review, never proof of failure. In the Elastic example r01 has a failed run although it alerted recently. Use --format json for per-rule statuses and evidence. Text summarizes unknowns by category. --output overwrites a report. Exit 2 means input/transport error, 1 means findings with --fail-on-findings, 0 means normal completion otherwise. Check warnings and unknowns even on exit 0.

## Supported inputs (one tenant, environment and space at a time)
* Elastic Security: custom detection rule NDJSON, JSON list or Kibana rules/_find response. Uses rule_id, enabled, name, created_at, query, language, index patterns and last execution when included. Some export metadata is skipped; export rules without related objects for best results. Patterns are logical source IDs, not proof of index activity. Optional alerts: @timestamp plus kibana.alert.rule.rule_id as dotted or nested keys, NDJSON, array or complete hits.hits with _source. No saved-object export conversion.
* Microsoft Sentinel: SecurityInsights Alert Rules List JSON (value array) or resolved alertRules resources. Uses name (rule identifier), properties.displayName, enabled and query when present. No ARM template evaluation. Queryless types remain in inventory. Provide separately mapped alerts using the rule name identifier, not display name.
* Wazuh: Manager GET /rules data.affected_items or array, id, description, status enabled/disabled. Optional alerts.json lines using rule.id and timestamp. Inventory does not contain full query logic. Some rules are grouping or low-level rules that do not produce alerts by design. Review alert eligibility and retention before interpreting silence.
* Splunk: saved/searches REST JSON entry, or CSV title,disabled,is_scheduled,search (optional id). Native REST ID is preferred, otherwise exact title. Preserve unique IDs across namespaces. Scheduled reports and saved searches may not be alerts. Export only the detection scope you intend to assess. Non-scheduled searches are noted.
* Normalized input: examples/sample_input.json preserves the original data interface. enabled defaults to true only for normalized records. Use unique nonempty string IDs. For unsupported shapes convert locally or select --product explicitly.
* CSV uses UTF-8, comma separator and a header. All importers also accept --alerts with rule_id,timestamp in CSV, JSON list, or NDJSON. Keep identifiers consistent across files. Time values are ISO-8601 (UTC if unspecified) or numeric epoch seconds/milliseconds in JSON. Select --now to match the snapshot, otherwise meta.generated_at or current UTC is used. Future evidence is rejected. Only supply --history-start when ALL alerts through the assessment instant are available for the selected rules. Missing history gives UNKNOWN unless the inventory reports a last alert time. A partial file without pagination metadata cannot be recognized automatically.

## Optional live inventory (experimental)
GET only. No writes, login, redirects or automatic alert downloads. Use only an authorized non-production HTTPS evaluation endpoint, a short-lived read-only credential and a trusted local machine. Set DW_AUTH to the full Authorization header through a secret manager or the masked prompt below. Never put credentials into files, URLs or command lines. The program sends that value to the chosen host. For internal certificates pass --ca path/to/approved-ca.pem. It will not bypass TLS verification.
 
| --product | --live base URL | Path added automatically | Typical authorization value |
|---|---|---|---|
| elastic | Kibana origin with optional /s/space-id | /api/detection_engine/rules/_find | ApiKey followed by encoded key |
| wazuh | Wazuh manager API origin including port | /rules | Bearer followed by manager JWT |
| splunk | Splunk management origin including port | /servicesNS/-/-/saved/searches | Bearer followed by supported token |
| sentinel | https://management.azure.com/subscriptions/SUB/resourceGroups/RG/providers/Microsoft.OperationalInsights/workspaces/WS | /providers/Microsoft.SecurityInsights/alertRules?api-version=2024-03-01 | Bearer followed by Azure management access token |

PowerShell from inside the project folder, with your actual endpoint and token entered interactively:
```powershell
$product = Read-Host "Product (elastic, wazuh, splunk, sentinel)"
$base = Read-Host "Trusted HTTPS base URL"
py -3 detectionruleaudit.py --product $product --live $base --prompt-auth --format json --output report.json
```
Live collection uses the credentials' visible scope only. Results can be incomplete even when totals match. Page limit 10,000, 32 MiB per response, 30-second socket timeout. Sentinel nextLink must stay on the same HTTPS origin and path. Sessions, proxy authentication and token refresh are not implemented. The PC reads files into memory, so use scoped exports. Reports may contain sensitive names, IDs and execution messages. Keep them local and protected.

## Evidence and interpretation
Add --evidence examples/evidence.json only for the matching inventory. Its optional keys are sources, fields, executions, dependencies. The last maps rule IDs to a dictionary of source IDs and required fields. It replaces any source list for that rule. Multi-source dependencies require explicit per-source mapping. Use fields_complete:true only with an authoritative full field inventory for that source. A stale field is an observation, not proof of a schema change. The maintenance check considers an active window or the configured recovery gap after its end. Large maintenance overlaps are not a full outage timeline.
 
Defaults: --silent-days 90, --exec-days 7, --field-days 7, --default-gap-hours 24. Source expected_max_gap_hours overrides the default. Rule-level summary prioritizes disabled, finding, unknown, review, no_issue_observed. Consult all findings, including source issues. Similar query text is a review candidate only. Whitespace and optional --ignore-case are applied conservatively to simple unquoted text. Settings, schedules, exceptions, and intent can differ. Do not remove rules based on matches. No queries are executed and no end-to-end effectiveness is certified.

## Verification and references
62 tests in this version, including 28 adapted original tests. Two original expectations changed: no execution history is unknown, and maintenance ending longer ago than the allowed gap no longer suppresses an outage. The CLI negative test deliberately emits errors for missing and malformed files. Tests use simulated responses. Separate local TLS smoke runs exercised all four paths with mock data. Documentation examples were also parsed for Elastic inventory, Sentinel inventory (control characters re-encoded as JSON) and Wazuh alert. No production instance or live vendor credentials were tested. Product versions and permissions may differ.
 
- https://www.elastic.co/docs/api/kibana/v8/operation/operation-findrules
- https://www.elastic.co/docs/solutions/security/detect-and-alert/manage-detection-rules
- https://www.elastic.co/docs/reference/security/fields-and-object-schemas/alert-schema
- https://learn.microsoft.com/en-us/rest/api/securityinsights/alert-rules/list?view=rest-securityinsights-2024-03-01
- https://documentation.wazuh.com/current/user-manual/api/reference.html
- https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/win-defender-logs-collection.html
- https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.3/search-commands/rest

For maintainers: keep product parsing in adapters.py and network transport in collect.py. Use sanitized test fixtures. External code contributions are currently closed; see CONTRIBUTING.md.

## 0.2.1 changes
JSON joins counts matched, excluded and unmatched records separately. enrich updates its arguments in place and returns the counts. Sentinel accepts the exact name or the exact full resource ID from the inventory. Display names and suffix matches across workspaces are never inferred. Unknown alerts still withhold the global history assertion. Only if the IDs are confirmed outside the selected scope, add the following to your --evidence JSON and rerun with the original files:
```json
{"out_of_scope_rule_ids":["retired-rule-7"]}
```
Excluded records are counted and filtered. IDs from the inventory cannot be excluded. Unknown execution IDs do not affect alert coverage. The matcher now collapses whitespace around ordinary quoted literals and skips Kusto // comments outside strings. It keeps unsupported quoting and comment syntax conservative. It does not establish semantic equivalence. Reference: https://learn.microsoft.com/en-us/kusto/query/comment

Use --prompt-auth in an interactive terminal for a masked prompt instead of environment credentials. Live responses have a combined 128 MiB payload limit and a 100,000-record ceiling in addition to the page limit. These limits do not bound decoded Python memory. Local input files are still read in memory.
