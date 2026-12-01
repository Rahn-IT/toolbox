# Shared DNS worker

Latest followup implemented a shared direct-DNS worker, explicitly started by main and stopped after iced exits. A single dedicated Tokio runtime thread owns the worker, independently of tab task lifetimes. No new dependency or runtime resource.

`Server::query` and `Server::signed_material` are async helpers that hide the bounded mpsc queue and oneshot reply handling. Replies are typed `Result<DnsResponse, dns::Error>`, including `Timeout`. Timeouts start at dispatch, excluding queue delay. DNSSEC validation queries use the same internal generic helper, preserving their response type and DNSSEC options.

Limits: 100 ms between starts per resolver socket address, four active queries per resolver, 32 active globally. Both the mpsc channel and worker pending queue are bounded to 128 entries. Other resolvers can advance while one is saturated. Caller cancellation drops its reply future, cancels queued or active work, and releases transport drivers. Worker shutdown releases waiting callers with `Unavailable`.

Individual direct-DNS timeout is three seconds and belongs to the worker. Removed the email DNS phase deadline wrapper and connection analyser resolver/authoritative lookup timeout wrappers. Existing DNSSEC diagnostic budgets remain; these bound the whole validation operation rather than individual network queries. OS hostname lookups retain their existing separate implementation.

Validation: full suite passed (319 passed, 13 ignored); cargo fmt --check, cargo check --locked, and clippy all-targets completed. Clippy reports existing project warning categories. Worker tests cover paced starts, concurrency limits, resolver independence, queue-time exclusion, timeout and transport replies, cancellation, and shutdown. A local UDP test verifies the public helper returns the typed timeout when no response arrives. DNSSEC and UDP/TCP fallback fixtures passed through the queue.

Recent UI refinements also show a port tag next to hostnames, parenthesized SRV owners under protocol names, and a single Nothing Found row under empty discovery headings. Implicit TLS prose is hidden from SRV results.

No new release build or commits. Tracking remains local.
