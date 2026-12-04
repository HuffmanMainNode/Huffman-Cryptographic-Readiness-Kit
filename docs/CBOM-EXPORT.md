# CycloneDX 1.7 CBOM export

HCRK emits a CycloneDX 1.7 BOM with cryptographic assets in `components[]` using `type: cryptographic-asset` and `cryptoProperties`.

## Mapping

| HCRK discovery | CycloneDX representation |
|---|---|
| ML-KEM | Algorithm asset, `primitive: kem`, standardized family and recognized parameter/security category when explicit |
| ML-DSA / SLH-DSA | Algorithm asset, `primitive: signature`, standardized family and recognized parameter/security category when explicit |
| AES | Algorithm asset, `primitive: block-cipher` or `ae`; explicit mode and key size are recorded when present |
| SHA-1 / SHA-2 / SHA-3 / MD5 | Algorithm asset, `primitive: hash` |
| RSA | Algorithm asset, `primitive: pke` or signature only when OAEP/PSS is explicitly identified; otherwise primitive is unknown |
| ECDSA / ECDH / finite-field DH | Algorithm assets with corresponding family and primitive |
| TLS / SSH / IPsec / IKE | Protocol asset with detected version where present |
| X.509 | Certificate asset with format only |

Pre-standard names such as Kyber, Dilithium and SPHINCS+ are not silently relabeled as their standardized successors. The exporter may preserve the observed alias and primitive but does not assign the standardized algorithm family or NIST quantum security category unless the standardized name and parameter set are actually present.

## Provenance and limits

Each emitted asset receives a stable HCRK reference and source properties for path, line, file SHA-256, scanner confidence and triage score. The CBOM does not contain source excerpts or private-key material. Unmapped findings are counted in BOM properties.

Static matches are discovery leads, not proof of runtime use, configuration, reachability or negotiated cryptographic parameters. HCRK's CBOM output profile is tested internally, but the project does not claim independent validation against the complete CycloneDX JSON Schema. Use a CycloneDX 1.7 validator in downstream release review.

The mapping follows the official [CycloneDX 1.7 JSON reference](https://www.cyclonedx.org/docs/1.7/json/), particularly the definitions of cryptographic assets, algorithm primitives/families, and protocol properties.
