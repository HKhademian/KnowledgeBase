<!-- kb: {"id":"kb-public/kb-uri","title":"kb:// URI Grammar","category":"specification","tags":["uri","links","graph"],"phrases":["kb uri grammar","links jsonl","public only"],"updatedAt":"2027-01-01T00:00:00Z","status":"active","edges":[{"rel":"see_also","target":"kb://entry/kb-public/pack-format"},{"rel":"see_also","target":"kb://entry/kb-public/security-model"}]} -->
# kb:// URI Grammar

Cross-references between entries, packs, sources, instances, and catalogs use the canonical `kb://` URI scheme.

## Syntax

```text
kb://<entityType>/<entityId>[/<path>][@<rev>][#<fragment>]
```

- **Entity types**: `entry`, `pack`, `source`, `instance`, `catalog`.
- **Entry ID**: `<packId>/<slug>[/<slug>...]` (e.g., `kb://entry/kb-public/pack-format`).
- **Revision (`@<rev>`)**: Optional `sha:<12..64 lowercase hex>` or `ver:<semver>`.
- **Fragment (`#<fragment>`)**: Optional lowercase heading slug (`[a-z0-9][a-z0-9-]*`).

## Strict Validation Rules

The URI parser performs pure syntactic validation with zero I/O and rejects:

- Uppercase characters anywhere in the URI.
- Query strings (`?`), percent-encoding (`%`), backslashes (`\`), control characters, and dot segments (`.` or `..`).
- URIs longer than 512 characters or segments longer than 128 characters.
- Reserved instance slugs (`__proto__`, `constructor`, `prototype`, Windows device names).
- Fragments appearing before `@<rev>`.

## Typed Edges and `index/links.jsonl`

Header `edges` support five typed relations: `supersedes`, `depends_on`, `relates_to`, `cites`, and `see_also`. Markdown inline links using `kb://...` are also extracted during indexing into `index/links.jsonl`.

## Verification and `--public-only`

Validate every link in a pack before publishing:

```sh
kb pack lint --dir ./my-pack --strict
kb pack lint --dir ./my-pack --strict --public-only
```

With `--public-only` (and `publicOnly: true` in MCP search/read), links targeting private or lower-trust internal namespaces are redacted or flagged so public packs never leak private identifiers.
