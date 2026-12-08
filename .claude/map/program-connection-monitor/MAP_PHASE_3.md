# Phase 3 — Keep overnight evidence bounded

Prerequisite: phase 2 supplies timed lifetime-scoped observations and coverage. Primary files are src/connection_monitoring/monitoring.rs and proposed src/connection_monitoring/monitoring/history.rs. The existing per-socket deques and event Vec grow indefinitely. Introduce a rolling session history with minute buckets, bounded recent points and selected incident windows. Keep chart widgets out of archived records. Work from monotonic timestamps and store local wall-clock anchors for display.

Use at least 1,440 minute buckets for the program. Proposed initial targets are 15 minutes of recent fine detail, 60 seconds before/after each incident and 64 MiB total history. Account for bytes/capacities of socket metadata, endpoints, maps, points, events, windows and indices. Limit transient input/trace queues separately in phase 2. Merge overlapping windows, prioritize brief reset records and preserve aggregates/coverage when detail expires. Stop seals partial post-windows. Evicted records have stable unavailable-detail markers. Handle 24h rollover, busy churn and datum arrival when already at budget.

Sum known directional deltas for a common wall interval and expose partial coverage. Keep the largest fresh RTT and its observed time; retain min/max where pixel reduction otherwise hides a spike. Retransmission counts are sums of valid nonnegative deltas. A first, reset or missing counter contributes no delta across that boundary.

| Fixture | Expected |
|---|---|
| Two sockets each ACK 100 B over the same second | 200 B/s aggregate |
| Twelve-hour gap | Missing interval, no flat line or throughput spike |
| One reset at 02:14, high normal turnover until 09:00 | Reset time/endpoint remains discoverable |
| Repeated bursts and overlapping windows | Bounded retention; coverage counters reflect dropped detail |
| Clock advances, repeats an hour or crosses midnight | Correct ordering and distinguishable date/offset |

Use a deterministic 24–48h synthetic replay before overnight live validation. Measure peak allocated history and working set separately. Run cargo fmt --check, cargo check --locked, cargo test --locked connection_monitoring.

Reserve reset summaries independently from chart detail. Retain the event row if detail expires. Preserve the selected event identity across live updates and show a count when even the incident-summary budget overflows. Preserve neutral last-seen counts during event storms; test rolling retention while browsing a still-retained incident.
