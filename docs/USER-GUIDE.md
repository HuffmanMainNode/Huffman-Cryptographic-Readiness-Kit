# HCRK User Guide

## Requirements

- Python 3.11 or newer.
- No runtime third-party dependencies for source scanning, dependency inventory, or the TLS probe.
- Optional `cryptography` package for X.509 certificate metadata inventory.
- Optional pytest installation for running the test suite.

## Install from a source checkout

```sh
python -m venv .venv
# Linux/macOS
. .venv/bin/activate
# Windows PowerShell
.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -e .
```

## Scan a local source/configuration tree

```sh
hcrk scan ./path/to/source --output hcrk-inventory.json
```

The scanner is read-only and combines heuristic text patterns with non-executing Python AST inspection of recognized cryptographic-library imports and calls. It emits deterministic triage scores and bands: AST API references rank higher than assignment-context matches, while comment/documentation matches rank lower. These scores are prioritization hints, not probabilities or severity ratings. It skips common key/certificate file extensions, common build/cache directories, symbolic links, binary files, and files above its size limit. The file-count limit includes skipped secret files, large files, and binary files. Non-Python languages receive heuristic text scanning only; the scanner does not prove runtime use.

Review the JSON report before sharing it. Evidence excerpts can contain sensitive configuration values even though common key-file extensions are excluded.

## Export a CycloneDX CBOM

Run `hcrk cbom ./source --project-name 'Application Name' --project-version '1.2.3' --output cbom.json`. HCRK scans local source with its read-only regex and Python AST discovery, then emits a CycloneDX 1.7 CBOM containing recognized algorithm, protocol, and certificate references. Source path, line, file hash, confidence, and triage score are carried as properties. Raw source excerpts and key material are not copied into the CBOM. The exporter counts but does not convert findings it cannot map safely. Static findings do not prove runtime use or negotiated configuration.

## Inventory the system trust store

Run `hcrk trust-store system --output system-trust-store.json`. This reads the current Python/OpenSSL default verification context on Linux/macOS and the Windows ROOT/CA certificate stores exposed by Python's SSL module. Install the optional parser with `python -m pip install -e '.[pki]'`. It records public certificate metadata only. It does not build chains, evaluate trust policies, check revocation, or prove application usage. macOS Keychain overrides and application-specific stores may not be represented.

## Inventory X.509 certificate metadata

Install the optional parser and scan a directory containing PEM/DER certificate files:

```sh
python -m pip install -e ".[pki]"
hcrk certificates ./path/to/certificates --output certificate-inventory.json
```

The command records certificate fingerprints, subjects, issuers, validity, public-key and signature algorithm metadata, basic constraints, and selected SAN values. It ignores non-certificate PEM blocks and does not parse private keys. It does not validate certificate chains, determine trust, inspect system trust stores, PKCS#12/JKS files, or prove that a certificate is deployed. Treat reports as sensitive because subject names and SANs can reveal infrastructure details.

## Export a CycloneDX CBOM

Run the source scanner in CycloneDX 1.7 output mode using `hcrk scan ./path/to/source --format cyclonedx --output hcrk-crypto.cdx.json`.

The exporter represents classified algorithm and protocol references as cryptographic assets. X.509, PKCS#11, and code-signing references that cannot safely be classified as concrete assets are preserved as HCRK metadata properties instead of being guessed into components. Each component retains source path, line, excerpt, and explicit heuristic classification. The report does not prove runtime use, implementation parameters, vulnerability, or PQC readiness. Review evidence before sharing because excerpts and paths can reveal sensitive details.

## Validate a planning profile

Validate the repository's general NIST planning profile or scope-restricted CNSA 2.0 reference profile:

```sh
hcrk profile validate profiles/general-nist/profile.json
hcrk profile validate profiles/cnsa-2/profile.json
```

The validator fails closed on unknown profile identifiers, missing required algorithm identifiers, duplicate values, and algorithms outside the CNSA 2.0 reference allowlist. It rejects lower CNSA parameter sets such as ML-KEM-768 and ML-DSA-65. The general NIST profile deliberately validates algorithm families rather than pretending there is one parameter set for every use case. A valid result is not deployment authorization, FIPS validation, or proof of deployed configuration.

## Validate a cryptographic transition record

Use `hcrk transition validate ./transition-record.json` to check migration state, profile scope, review dates, and evidence gates. A CNSA 1.0 interim record must name a CNSA 2.0 target, include an expiry, risk owner, approval reference, and compensating controls, and explicitly claim `interim-not-cnsa2`. A `pqc-verified` record must identify an independent verifier distinct from the implementer and cite verification evidence. This is a record validator, not an evidence authenticator or migration engine. It never authorizes deployment.

## Sign and evaluate agent action requests

Install the optional Ed25519 support with `python -m pip install -e '.[agent]'`. The `hcrk agent sign-policy`, `sign-request`, and `sign-approval` commands sign JSON documents with an organization-managed Ed25519 PEM private key; the key is never generated or stored by HCRK. Supply `--password-env ENV_NAME` for an encrypted PEM key whose password is held in that environment variable.

Generate organization-managed Ed25519 keys outside HCRK, for example with OpenSSL: `openssl genpkey -algorithm ED25519 -out policy-signing-key.pem` and `openssl pkey -in policy-signing-key.pem -pubout -out policy-trust.pub`. Generate separate agent and approver keys. Export the base64 raw public key for the signed policy with `hcrk agent public-key --key agent-signing-key.pem` and the same command for the approver key. Never commit private keys. The policy trust public key must be distributed independently.

Sign documents with `hcrk agent sign-policy`, `hcrk agent sign-request`, and `hcrk agent sign-approval`, each requiring `--key` and `--output`. Use `--password-env` for encrypted PEM keys. Evaluate a signed request with `hcrk agent authorize --policy policy.json --request request.json --policy-key policy-trust.pub --approval approval.json --ledger ./agent-ledger.sqlite3`. A ledger path is required: HCRK records allow and deny decisions in a local SQLite hash chain and atomically reserves a unique nonce for allowed requests. Verify the ledger with `hcrk agent ledger verify ./agent-ledger.sqlite3`. The policy trust key must be distributed independently. The evaluator verifies policy, agent request, and optional human-approval signatures; applies exact action/resource/scope allowlists; defaults to deny; blocks non-overridable key export, audit disablement, policy self-modification, trust-anchor removal, cryptographic downgrade, and security-control disablement; and requires a separate signed human approval for high-impact operations.

This is a decision engine, not an execution boundary. It does not perform the requested action, enforce the decision at an operating-system or API boundary, or maintain a persistent nonce/replay registry. The calling system must enforce the decision and implement replay protection. A valid signature authenticates the signed document under the configured key, not the wisdom of the policy.

## Validate firmware and hardware-root evidence

Use `hcrk firmware validate ./firmware-readiness.json` to validate operator/vendor-supplied firmware-signing and hardware-root-of-trust metadata. The validator recognizes LMS/XMSS only with the declared NIST SP 800-208 reference, and ML-DSA/SLH-DSA with their corresponding FIPS references. It checks evidence state, signer/trust-anchor fingerprints, root type, and independent-verification fields. It does not inspect firmware binaries, interrogate TPMs/HSMs, build or verify signing chains, or cryptographically verify LMS/XMSS signatures. This is an evidence-record validator, not a hardware collector.

## Validate migration plans and remediation exceptions

Use `hcrk migration-plan validate ./migration-plan.json` to check plan structure, approval state, independent-verification requirements, and rollback evidence. An executing plan with required approval pending is rejected; a verified plan requires passed independent verification and evidence references. Use `hcrk exception validate ./remediation-exceptions.json` to check non-upgradable-system exceptions. Accepted residual risk requires a named authority, compensating controls, and evidence references. These validators do not execute plans, accept organizational risk, or prove that controls work.

## Validate asset and vendor evidence records

Validate one asset record or a JSON array of asset records with `hcrk asset validate ./assets.json`. Validate vendor PQC evidence with `hcrk vendor validate ./vendor-evidence.json`. These commands check the published record fields, enums, dates, duplicate identities, and selected evidence gates. A vendor claim marked independently tested or verified requires a hashed test report or certificate reference. FIPS references are recorded but not automatically checked against the CMVP database. The validators do not discover assets, authenticate vendors, download evidence, or verify that a product supports a claimed algorithm.

## Inspect SSH key-exchange advertisements

Use `hcrk ssh example.org --port 22 --output ssh-kex.json` to send an SSH identification string and a bounded KEXINIT proposal, parse the server's advertised key-exchange, host-key, cipher, MAC, and compression lists, then close before key exchange or authentication. The report flags possible post-quantum/hybrid algorithm-name matches for manual review. It does not complete key exchange, verify the host key, authenticate, or prove that a candidate algorithm can be negotiated. The client proposal is only a discovery message, not a claim that HCRK implements those algorithms.

## Probe TLS 1.2 and TLS 1.3 separately

Use `hcrk tls-matrix example.org --port 443 --output tls-matrix.json` to attempt one independently constrained handshake for TLS 1.2 and one for TLS 1.3. The report records each outcome separately and retains failures rather than treating one failed attempt as proof that a protocol is unsupported. The standard Python SSL API used here does not expose the negotiated TLS named group, so PQC/hybrid key exchange status is explicitly `unknown`. This is not a complete TLS audit. Only probe systems you own or are authorized to assess.

## Inspect one TLS endpoint

Only inspect systems you own or are authorized to assess.

```sh
hcrk tls example.org --port 443 --output tls-observation.json
```

This makes one TLS connection using the local Python/OpenSSL defaults and normal certificate verification. It is not a full TLS audit and does not establish whether post-quantum or hybrid key exchange is supported.

## Build and verify an offline installation bundle

Install the build frontend and setuptools in the build environment (`python -m pip install build 'setuptools>=77'`), then run `python tools/offline_bundle.py build --outdir dist/hcrk-offline`. This creates a wheel, source distribution, SHA-256 manifest, and checksum list. Add `--include-pki` while connected to download the optional cryptography wheels for the current platform/Python environment. Copy the bundle to the offline target and verify it with `python tools/offline_bundle.py verify dist/hcrk-offline` before installation.

Core installation uses the wheel without network access: `python -m pip install --no-index --no-deps --find-links dist/hcrk-offline hcrk==0.1.0`. For the optional PKI feature, install with the bundled wheelhouse: `python -m pip install --no-index --find-links dist/hcrk-offline/wheelhouse --find-links dist/hcrk-offline 'hcrk[pki]==0.1.0'`.

The CI matrix builds and verifies the core wheel/sdist bundle on Python 3.11, 3.12, and 3.13, then installs the wheel in a fresh virtual environment with `--no-index` and confirms the installed CLI entry point. The bundle is currently unsigned. SHA-256 checksums detect file changes but do not authenticate the publisher. The wheelhouse is specific to the build platform and Python compatibility. This initial builder does not claim reproducible builds or cross-platform binary coverage.

## Run tests

```sh
python -m pip install -e ".[dev]"
python -m pytest
```

## Exit behavior

- Exit 0: command completed and emitted a report.
- Exit 2: invalid input or operational error.

## Operational caution

Do not treat heuristic findings as confirmed vulnerabilities. Validate findings against actual runtime configuration, vendor documentation, protocol negotiation, and system ownership. HCRK 0.1.0 does not change files, rotate keys, rewrite certificates, or re-encrypt data.
