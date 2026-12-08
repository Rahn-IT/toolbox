# Phase 4 — Make the morning review usable

Prerequisite: phase 3 supplies bounded buckets, incident windows, lifetime IDs and coverage. Modify src/connection_monitoring.rs and monitoring/view.rs, update tab-manager screenshot fixtures and matching screenshots. Keep the program picker from phase 1. Start on one click. Session header shows program, elapsed time, active sockets, capture status and Stop. Reviewing old events or another tab leaves the selected program recording. Stop retains a reviewable in-memory session.

Lay out the 24h event strip and event table above drill-down. Use fixed labels Time / Event / Remote endpoint / Local port. Provide Live and range controls, toggles for All activity, and a visible partial/unavailable capture status. Keyboard and mouse select the same lifetime and interval. Distinguish same-endpoint pooled sockets, IPv6 scope and repeated local clock times. Present neutral last-seen and later first-seen observations in polling-only mode. Prevent ordinary pool turnover from burying a reset. Use a compact empty state for Waiting for connections.

Reuse iced_aksel for the selected socket's three charts. Before: per-card elapsed x axes and full polylines. After: a shared time range and a bounded set of points per visible pixel range. Split series at missing observations, show units on every axis and distinguish missing from zero. Keep historical selection stable under refresh and retention pressure. Preserve clipped rendering at minimum window size. No freeform inputs or diagnostic paragraphs.

| Review fixture | Exit criterion |
|---|---|
| One overnight reset among hundreds of closes | Time, direction and endpoint visible without scrolling; detail one click away |
| Incoming reset on connect attempt | Distinct from losing an established connection |
| Trace permission denied, one socket disappears | Last seen is findable; reset count unavailable |
| App error while TCP idle | Neutral transport observations, no SQL diagnosis |
| One socket affected in pool | Sibling sockets' charts remain distinguishable |

Run cargo fmt --check, cargo check --locked, cargo test --locked connection_monitoring, cargo test --locked tcp_statistics and UI fixture checks at 1150×700 and 1400×850. Measure 100-socket churn and separately run elevated/limited Windows and Linux coverage trials with known events. Publish session duration, sampling delay, missing events/overflows, CPU, peak memory and operator result; record any platform tests that require access.

Always show a selectable last-seen summary, even while reset capture is available, with totals and drill-down so churn cannot bury a confirmed reset. Separate reset-capture and metric-sampling coverage. On a retained event with evicted chart detail show Detail expired; where the socket was too short-lived for a baseline show No samples. Stop can briefly show Stopping during the bounded drain.
