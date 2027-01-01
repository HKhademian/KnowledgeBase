<!-- kb: {"id":"kb-public/pack-format","title":"Pack Format","category":"specification","tags":["pack","jsonl","markdown","index"],"phrases":["markdown only prose","line 1 header","derived index"],"updatedAt":"2027-01-01T00:00:00Z","status":"active","edges":[{"rel":"see_also","target":"kb://entry/kb-public/kb-uri"},{"rel":"see_also","target":"kb://entry/kb-public/overview"}]} -->
# Pack Format

A KnowledgeBase pack is a plain directory containing a `pack.jsonl` manifest, UTF-8 LF Markdown entries, optional sidecars, and a deterministic derived `index/` directory.

## Markdown-Only Prose Invariant

Human prose belongs exclusively in `.md` files. Persisted JSON and JSONL files reject prose keys (`body`, `bodyMd`, `content`, `description`, `summary`, `notes`, `abstract`, `excerpt`, `snippet`, `text`, `reason`) and multi-line strings.

## Pack Manifest (`pack.jsonl`)

`pack.jsonl` contains exactly one compact JSONL line:

```json
{"schemaVersion":1,"packId":"kb-public","title":"KnowledgeBase Public Documentation","version":"0.1.0","trust":"official","entryCount":8,"updatedAt":"2027-01-01T00:00:00Z"}
```

## Line-1 JSON Header

Each `.md` entry begins on line 1 with a single-line HTML comment containing valid JSON (max 4,096 bytes):

```markdown
<!-- kb: {"id":"kb-public/example","title":"Example","category":"guides","tags":["example"],"phrases":["example phrase"],"updatedAt":"2027-01-01T00:00:00Z"} -->
```

- `id` must be prefixed with `<packId>/`.
- `title` is capped at 120 characters; `phrases` at 8 items (64 chars each).
- Optional fields include `status`, `version`, `aliases`, `refs`, `edges`, `supersedes`, `evidenceTier`, and `provenance`.

## Optional Sidecars

- `<entry>.meta` (or `<entry>.md.meta`): Externalizes header metadata so the Markdown file stays untouched.
- `<entry>.summary.md`: Provides a compact summary for budgeted reads.

Orphan or conflicting sidecars fail indexing.

## Derived `index/` Files and Compressed Transport

Running `kb index rebuild` deterministically generates UTF-8 LF files under `index/`:

- `entries.jsonl`: Lean entry metadata (`<= 250 B/row` target density excluding `sha256` and `byteLength`).
- `categories.jsonl`, `tags.jsonl`, `phrases.jsonl`: Inverted facet rollups.
- `hashes.jsonl`: SHA-256 digests, file byte lengths, header byte lengths, and optional summary byte ranges for HTTP range fetches.
- `links.jsonl`: Extracted `kb://` graph edges (see [kb:// URI Grammar](kb://entry/kb-public/kb-uri)).
- Optional `*.jsonl.gz` siblings for compressed static HTTP transport.
