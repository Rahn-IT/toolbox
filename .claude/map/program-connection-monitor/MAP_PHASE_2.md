# Phase 2 — Record attributable observations

Prerequisites: phase 1 ProgramKey/session and phase 0's per-platform result. Keep src/connection_monitoring/monitoring.rs as session owner. Reuse monitor_connection, enumerate, the tuple map, native lifetime Key, child UUID and cancellation guard. Add a lifetime record behind a tuple when native identity changes. Include program selection and collecting UUID in result dispatch. Never append a reused tuple's samples to an older lifetime. Keep old evidence addressable from the event table.

In src/tcp_statistics.rs, windows.rs and linux.rs, implement only verified event and counter capabilities. Separate native event ingestion and polling. Proposed event distinction: enum ResetDirection { Sent, Received }; distinguish attempt, established, and unknown phase independently. Enrollment, direction, identity and delivered/lost data all need their own availability. Bind provider timestamps and incarnation to selected owner, namespace/compartment and event occurrence time. If identity cannot be proven, show the limitation. Clean up leased EStats and event subscription on cancellation. Protect other subscribers; keep event metadata only.

Update State::snapshot and State::update: classify first sighting, last seen, terminal state, sampler errors/recovery and discontinuity. A failed/incomplete ownership snapshot cannot close every missing socket. Retry eligible surviving sessions with bounded backoff. Refresh age/freshness on each valid delta independently, using elapsed monotonic time. Record timestamped loss or clock-anchor breaks. Bound concurrent native calls and pending delivery, preserve fair access, benchmark Windows pre/post verification table reads, skip overdue work visibly. Stop seals recording and handles in-flight completion deterministically.

| Fixture | Expected |
|---|---|
| Error followed by valid samples | Visible gap; fresh baseline |
| One direction absent | Other byte rate stays available |
| Same tuple, new creation marker | New lifetime even between successful polls |
| One true reset + reordered/duplicate delivery | One attributable observation, stable event time |
| Shared socket/foreign task/ambiguous ownership | No guessed owner |
| Closed or stopped with pending sampler | No post-cutoff samples |

Run cargo fmt --check, cargo check --locked, cargo test --locked connection_monitoring, cargo test --locked tcp_statistics. Verify native loopback and cancellation/lease cleanup on both platforms. Preserve baseline-only operation when the reset provider is unavailable.

Maintain a bounded retired-lifetime join for delayed, pre-close records, invalidating all affected joins across provider loss or collector restart. Re-establish ownership proof before attributing later events. Keep confirmed observation, direction, phase and proven termination distinct. During Stop drain pre-cutoff events to a bounded watermark or mark tail coverage partial, then freeze. Scope reset capture, attribution and metric sampling coverage independently. Event timestamp is independent of callback arrival. A validated terminal counter contributes the remaining delta once; otherwise the tail has no samples.
