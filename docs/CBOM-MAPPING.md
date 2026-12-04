# CycloneDX CBOM Mapping

HCRK exports heuristic source-discovery findings as a CycloneDX 1.7 JSON CBOM using the official cryptographic-asset object model.

## Mapping rules

- Algorithm references with a known CycloneDX family are represented as cryptographic-asset components with algorithm asset type and the known family/primitive only.
- TLS, SSH, and IPsec references are represented as cryptographic-asset protocol components.
- SSL is represented as protocol type other; HCRK does not equate SSL with TLS.
- Ambiguous RSA references omit a family identifier and use primitive unknown rather than guessing RSA encryption versus signature use.
- X.509, PKCS#11, and code-signing references remain metadata properties until evidence can classify a concrete certificate, interface, or signing operation.
- Each exported component carries HCRK source path, line, excerpt, and heuristic classification.
- Component references are stable for identical finding records. The BOM omits a generated timestamp and serial number to keep repeated exports from identical inputs reproducible.

## Interpretation boundary

The source scanner is a pattern-based static reference finder. It does not prove that a cryptographic operation executes, identify all parameter sets, resolve dynamic code, inspect binaries, or establish a vulnerability. The CBOM must not be represented as a complete inventory or as evidence of compliance. Missing findings are not evidence of absence.

## Standards references

- CycloneDX 1.7 JSON reference: https://www.cyclonedx.org/docs/1.7/json/
- CycloneDX Cryptography Registry: https://www.cyclonedx.org/registry/cryptography/
- ECMA-424, 2nd Edition: https://ecma-international.org/wp-content/uploads/ECMA-424_2nd_edition_december_2025.pdf

HCRK does not vendor the full CycloneDX schema in this initial exporter. Validate release artifacts with the official CycloneDX 1.7 schema or an official supported validator before treating them as interoperable exchange artifacts.
