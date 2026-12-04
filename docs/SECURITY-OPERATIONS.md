# Security Operations and Safe Use

## Before scanning

- Confirm ownership or written authorization for the target.
- Prefer a read-only account and representative test environment.
- Avoid scanning directories containing production secrets or regulated personal data.
- Choose an output path with appropriate filesystem permissions.
- Treat output as sensitive until reviewed and redacted.

## Interpreting source discovery

The source scanner uses text-pattern matching. A match may be a comment, example, dead code, test fixture, or unused dependency. A missing match does not prove an algorithm is absent. Validate important findings against runtime configuration, dependency manifests, network negotiation, vendor evidence, and code paths.

## TLS endpoint probe

The TLS command makes one outbound connection to the explicitly named host and port, using the local Python TLS stack and default certificate verification. It does not scan port ranges, enumerate all server-supported ciphers, inspect the server comprehensively, or prove hybrid/PQC negotiation.

Only use it on endpoints you are authorized to assess. Network observations may be logged by the target and intermediaries.

## Handling reports

- Review raw reports before sharing them.
- Redact hostnames, internal paths, banners, configuration fragments, and sensitive inventory details as required.
- Never attach private keys, decrypted content, authentication tokens, or customer data.
- Store evidence with appropriate access controls and retention.

## Production boundary

HCRK 0.1.0 is discovery-only. It does not rotate keys, alter TLS services, change certificate authorities, sign firmware, modify devices, or re-encrypt files. No production migration should be inferred from a report.
