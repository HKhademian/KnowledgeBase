<!-- kb: {"id":"kb-docs/pack-format","title":"Pack Format","category":"specification","tags":["pack","jsonl","markdown","index"],"phrases":["markdown only prose","line 1 header","derived index"],"updatedAt":"2027-01-01T00:00:00Z","status":"active","edges":[{"rel":"see_also","target":"kb://entry/kb-docs/kb-uri"},{"rel":"see_also","target":"kb://entry/kb-docs/overview"}],"evidenceTier":"verified-code","provenance":{"sourceRef":"src/pack/indexer.mjs","observedAt":"2027-01-01T00:00:00Z","versionScope":"0.1.0","sourceTrust":"first-party"}} -->
# Pack Format

A KnowledgeBase pack is a directory containing a `pack.json` manifest, UTF-8 Markdown files with LF line endings, optional sidecar files, and a generated `index/` directory.

## Prose Stays in Markdown

Human-readable prose belongs only in `.md` files. JSON and JSONL files reject prose keys (`body`, `bodyMd`, `content`, `description`, `summary`, `notes`, `abstract`, `excerpt`, `snippet`, `text`, `reason`) and multi-line strings.

## Pack Manifest (`pack.json`)

`pack.json` is a UTF-8 LF JSON object, formatted with 2-space indentation when written by `kb`:

```json
{
  "schemaVersion": 1,
  "packId": "kb-docs",
  "title": "KnowledgeBase Public Documentation",
  "version": "0.1.0",
  "trust": "official",
  "entryCount": 9,
  "updatedAt": "2027-01-01T00:00:00Z"
}
```

## Line-1 JSON Header

Each `.md` entry starts on line 1 with a single-line HTML comment containing valid JSON (up to 4,096 bytes):

```markdown
<!-- kb: {"id":"kb-docs/example","title":"Example","category":"guides","tags":["example"],"phrases":["example phrase"],"updatedAt":"2027-01-01T00:00:00Z"} -->
```

- `id` must start with `<packId>/`.
- `title` may be up to 120 characters, and `phrases` may contain up to 8 items of 64 characters each.
- Optional fields include `status`, `version`, `aliases`, `refs`, `edges`, `supersedes`, `evidenceTier`, and `provenance`.

## Optional Sidecars

- `<entry>.meta` (or `<entry>.md.meta`) stores header metadata outside the Markdown file so the source file does not need to be edited.
- `<entry>.summary.md` provides a short summary for budgeted reads.

Orphan or conflicting sidecars cause indexing to fail.

## Generated `index/` Files

Running `kb index rebuild` writes UTF-8 LF files under `index/`:

- `entries.jsonl`: Entry metadata (targeting at most 250 bytes per row, excluding `sha256` and `byteLength`).
- `categories.jsonl`, `tags.jsonl`, and `phrases.jsonl`: Inverted lookup indexes for filtering.
- `hashes.jsonl`: SHA-256 digests, file lengths, header lengths, and optional summary byte ranges for HTTP range reads.
- `links.jsonl`: Extracted `kb://` links (see [kb:// URI Grammar](kb://entry/kb-docs/kb-uri)).
- Optional `*.jsonl.gz` siblings for compressed static HTTP delivery.
