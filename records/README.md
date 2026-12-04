# Engineering Record Library

Durable, version-controlled case files for every identified concern, anomaly, failure, regression, near miss, and corrective action.

Every item receives a permanent identifier in the form HCRK-ER-NNNNNN. IDs are allocated monotonically from registry.json and never reused. Each record has a structured record.json, a human-readable record.md, and an evidence/ directory.

GitHub Issues are the live communication and action surface. This library is the version-controlled record. Cross-link both directions. Every distinct failure occurrence gets its own ID even when multiple occurrences share one root cause.

Do not silently rewrite history. Append dated updates and preserve corrections. Never store secrets, private keys, tokens, or sensitive customer data.

Git history is tamper-evident to a degree, but not immutable against privileged history rewrites or deletion. Protected branches, signed releases, and an independently retained mirror are required for stronger preservation.
