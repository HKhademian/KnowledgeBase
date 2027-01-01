<!-- kb: {"id":"kb-docs/kb-uri","title":"kb:// URI Grammar","category":"specification","tags":["uri","links","graph"],"phrases":["kb uri grammar","links jsonl","public only"],"updatedAt":"2027-01-01T00:00:00Z","status":"active","edges":[{"rel":"see_also","target":"kb://entry/kb-docs/pack-format"},{"rel":"see_also","target":"kb://entry/kb-docs/security-model"}],"evidenceTier":"verified-code","provenance":{"sourceRef":"src/pack/uri.mjs","observedAt":"2027-01-01T00:00:00Z","versionScope":"0.1.0","sourceTrust":"first-party"}} -->
# kb:// URI Grammar

Links between entries, packs, sources, instances, and catalogs use the `kb://` URI scheme.

## Syntax

```text
kb://<entityType>/<entityId>[/<path>][@<rev>][#<fragment>]
```

- **Entity types**: `entry`, `pack`, `source`, `instance`, and `catalog`.
- **Entry ID**: `<packId>/<slug>[/<slug>...]`, for example `kb://entry/kb-docs/pack-format`.
- **Revision (`@<rev>`)**: Optional `sha:<12..64 lowercase hex>` or `ver:<semver>`.
- **Fragment (`#<fragment>`)**: Optional lowercase heading slug (`[a-z0-9][a-z0-9-]*`).

## Validation Rules

The parser validates syntax without doing any I/O. It rejects:

- Uppercase characters anywhere in the URI.
- Query strings (`?`), percent-encoding (`%`), backslashes (`\`), control characters, and dot segments (`.` or `..`).
- URIs longer than 512 characters or path segments longer than 128 characters.
- Reserved instance names (`__proto__`, `constructor`, `prototype`, and Windows device names).
- Fragments placed before `@<rev>`.

## Link Relations and `index/links.jsonl`

Header `edges` support five relation types: `supersedes`, `depends_on`, `relates_to`, `cites`, and `see_also`. Inline Markdown links that use `kb://...` are also extracted into `index/links.jsonl` when the index is built.

## Checking Links Before Publishing

Validate every link in a pack with `kb pack lint`:

```sh
kb pack lint --dir ./my-pack --strict
kb pack lint --dir ./my-pack --strict --public-only
```

With `--public-only` (or `publicOnly: true` in MCP search and read calls), links to private or lower-trust internal namespaces are flagged or removed so public packs do not expose private identifiers.
