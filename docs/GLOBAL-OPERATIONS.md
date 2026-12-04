# Global Operations and Internationalization

HCRK is intended for organizations operating across jurisdictions, languages, platforms, and network conditions. It must not assume a US-only environment.

## Locale-neutral data rules

- Machine-readable timestamps use RFC 3339 / ISO 8601. Include an explicit UTC offset; use UTC (`Z`) for generated evidence timestamps unless the source system's local time is material.
- Store both the original timestamp and normalized UTC timestamp when preserving external evidence.
- Use ISO 3166 country codes only where a jurisdiction field is required. Do not infer jurisdiction from language, IP address, or server location.
- Use UTF-8 for text, JSON, CSV, and report output.
- Preserve original hostnames, certificate subjects, distinguished names, and vendor product identifiers. Do not translate identifiers.
- Use Unicode normalization only when comparing text; preserve the original source value in evidence.
- Use locale-independent numeric formats in machine-readable reports: decimal point, no thousands separators.
- Keep human-facing dates unambiguous (for example, 2026-12-04) and avoid ambiguous forms such as 04/12/26.
- Do not assume a country-specific legal deadline or security profile applies globally.

## Platform support

The command-line interface targets Python 3.11+ and should remain usable on supported Linux, macOS, and Windows environments. Shell examples must identify their shell. Avoid POSIX-only instructions where a PowerShell equivalent can be supplied.

HCRK must remain useful in disconnected and restricted environments:
- local scan and report generation must not require an account or cloud service;
- no telemetry or outbound connection occurs during local source and dependency inventory;
- the TLS probe is an explicit network action initiated by the operator;
- future package bundles must document provenance, hashes, dependencies, and offline installation steps.

## Language strategy

English is the initial canonical technical language. User-facing documentation should use plain international English, define acronyms at first use, and avoid idioms. Future translations must preserve normative terms such as MUST, SHOULD, and MAY consistently. Each translation should identify the source revision and must not silently change technical requirements.

## Jurisdiction and compliance boundary

HCRK is a technical assessment aid, not legal advice or a certification authority. CNSA 2.0 is not a universal enterprise profile. Organizations must select requirements based on their actual jurisdiction, sector, contracts, threat model, and regulator. Reports should record the selected policy profile and the authority for selecting it.

## Data minimization

Inventory reports can expose infrastructure topology, hostnames, software versions, certificate identities, and operational weaknesses. Keep data local by default, restrict access, redact before sharing, and define retention and deletion periods appropriate to the organization.
