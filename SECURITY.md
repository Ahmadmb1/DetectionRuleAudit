# Security policy

DetectionRuleAudit is a preview. Use only in authorized, non-production evaluation
environments unless the rights holder issues separate written permission.
The version currently reviewed is v0.2.1-preview. Security fixes and supported
release versions are at the maintainer's discretion. No service-level
commitment is implied.

## Reporting a vulnerability

Use the official repository's **Security > Report a vulnerability** private
reporting option once enabled. If that option is unavailable, contact the
maintainer at **10ahmad@gmail.com** (subject: `DetectionRuleAudit Security Report`) and
request a secure way to share details. Do not include vulnerability details in a public issue.

Please provide a minimal, sanitized reproduction, the version, affected
component, expected and observed behavior, and impact. Never attach
live credentials, tokens, customer logs, private keys, production reports
or identifiable personal data. Do not interact with systems without their
owner's authorization. Coordinate disclosure privately with the maintainer.

## Handling data

Use a read-only credential scoped to the evaluation environment. Prefer
the masked authorization prompt. TLS verification is required in the
live collector. The collector retrieves rule inventory only and live
product interoperability remains experimental. Treat exported inputs
and reports as sensitive and retain them locally under applicable policy.
