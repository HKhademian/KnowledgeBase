<!-- kb: {"id":"kb-docs/locks","title":"KnowledgeBase Concurrency and Lease Rules","category":"instructions","tags":["locks","leases","daemon"],"phrases":["concurrency rules","fenced ttl leases"],"updatedAt":"2026-12-31T09:00:00Z"} -->
# KnowledgeBase (KB) Concurrency & Lease Rules

1. Distributed mutation and schedule ownership uses fenced TTL leases (`tryAcquireLease`, `renewLease`, `releaseLease`) with strictly monotonic `fencingToken` values.
2. Stale or mismatched fencing tokens MUST fail closed (`409 Conflict`).
3. Single-pod local file storage (`KbStorage_File`) declares `capabilities: { multiPod: false, scheduler: false }` and must never be used for multi-pod scheduling.
4. Local daemon state (`kb-daemon`) uses an `lstat`-verified `0700` runtime directory and `0600` Unix socket (`<= 104 B`) or current-user ACL Windows Named Pipe with zero TCP listeners.
