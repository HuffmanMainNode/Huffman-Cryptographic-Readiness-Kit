# HCRK User Guide

## Requirements

- Python 3.11 or newer.
- No runtime third-party dependencies for the discovery CLI.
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

The scanner is read-only and uses heuristic text patterns. It skips common key/certificate file extensions, common build/cache directories, symbolic links, binary files, and files above its size limit. It does not parse every language or configuration format and does not prove runtime use.

Review the JSON report before sharing it. Evidence excerpts can contain sensitive configuration values even though common key-file extensions are excluded.

## Inspect one TLS endpoint

Only inspect systems you own or are authorized to assess.

```sh
hcrk tls example.org --port 443 --output tls-observation.json
```

This makes one TLS connection using the local Python/OpenSSL defaults and normal certificate verification. It is not a full TLS audit and does not establish whether post-quantum or hybrid key exchange is supported.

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
