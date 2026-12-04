# Release, Integrity, and Verification Policy

## Release artifacts

A release is not considered complete until it has:
- source tag and commit identity;
- source archive and built distribution;
- SHA-256 checksums for every artifact;
- dependency inventory and license notices;
- software bill of materials where the selected format/tooling is available;
- test results tied to the exact source commit;
- documented build environment and commands;
- signature or attestation with independently published verification instructions.

## Evidence language

Use these terms precisely:
- **Built:** the build command completed.
- **Tested:** named tests ran against the stated commit and passed.
- **Rebuilt independently:** a second environment rebuilt the artifact and compared outputs.
- **Signed:** a signature exists and its verification identity is documented.
- **Verified:** the documented verifier checked the exact evidence and passed.
- **Certified/validated:** only when a recognized authority has issued applicable certification or validation evidence.

Do not use "secure", "tamper-proof", "quantum-proof", "AI-proof", "FIPS compliant", or "NSA approved" as blanket product claims.

## Report integrity

Current discovery reports include per-file SHA-256 digests for files scanned. These hashes identify observed content but do not authenticate the report or its origin. A future signed-report feature must sign a canonical serialization and bind the signature to tool version, configuration, source commit, and report schema.

## Independent verification

The component that performs a migration must not be the sole component that declares it successful. The verifier must independently inspect the resulting state and compare it with the approved plan. Human approval remains required for key retirement, trust-anchor removal, production cryptographic changes, and irreversible recovery actions.
