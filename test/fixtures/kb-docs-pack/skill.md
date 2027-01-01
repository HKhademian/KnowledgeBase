<!-- kb: {"id":"kb-docs/skill","title":"KnowledgeBase Query and Authoring Skill","category":"instructions","tags":["skill","query","authoring"],"phrases":["query workflow","authoring workflow"],"updatedAt":"2026-12-31T09:00:00Z"} -->
# KnowledgeBase (KB) Query & Authoring Skill

## Query Workflow

1. List subscribed sources with `kb_sources_list` or `kb catalog list`.
2. Search lean metadata indexes with `kb_search` before fetching full bodies.
3. Read specific entries on demand with `kb_read` (untrusted data envelope).

## Authoring Workflow

1. Every Markdown entry MUST start on line 1 with a `<= 4 KB` `<!-- kb: {...} -->` JSON header using LF-only line endings and no BOM.
2. Entry `id` MUST be namespaced as `<packId>/<slug>` and validated with `additionalProperties: false`.
3. Rebuild derived `index/*.jsonl` files deterministically after edits and run `kb doctor` before committing.
