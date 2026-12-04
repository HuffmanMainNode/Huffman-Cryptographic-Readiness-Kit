# Inventory Report Schema

The 0.1.0 scanner emits JSON with these top-level fields:

| Field | Type | Meaning |
|---|---|---|
| schema_version | string | Report schema version |
| tool | object | Tool name, version, component |
| scan | object | Target, mode, counts, limits, truncation |
| findings | array | Heuristic references discovered in text |
| errors | array | Paths that could not be read |
| limitations | array | Known coverage and interpretation limits |

Each finding includes:
- `path`: path relative to the scanned root, or the single file path;
- `line`: 1-based line number;
- `category`: detected algorithm, protocol, or technology label;
- `description`: broad interpretation, not a vulnerability verdict;
- `evidence`: truncated matching line excerpt;
- `file_sha256`: SHA-256 of the scanned file contents at scan time;
- `confidence`: currently always `heuristic`.

The file digest is an evidence identifier, not a signature, proof of origin, or integrity guarantee for the complete report. Reports may expose sensitive configuration excerpts and must be handled accordingly.

Future schema changes must increment the schema version and include migration notes.
