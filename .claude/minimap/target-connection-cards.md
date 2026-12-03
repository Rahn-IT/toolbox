# Minimap: Monitor target connections as compact cards

**Slug**: target-connection-cards
**Created**: 2026-12-03
**Status**: Superseded at user request. Monitoring implementation removed; native collectors and initial list retained. Do not execute this plan.

## Checklist

- [x] Phase 1 — Group connection rows by target
- [x] Phase 2 — Share native collection fairly across connections
- [ ] Phase 3 — Follow target membership and render compact cards
- [ ] Phase 4 — Verify lifecycle, scheduling and presentation

## Goal

Group Connection monitoring by remote IP:port with an open connection count. Opening a target monitors all its current connections and automatically discovers new ones. Each connection has a compact card with its own status, observed times and three charts in one horizontal row. Closed cards retain their charts within a bounded history. No event log or expandable controls.

## Confirmed decisions

- User replaced individual connection selection/reconnection matching with target grouping. New local ports, PIDs and programs do not prevent membership in the same target.
- User wants all connections to the selected target monitored, with new connections discovered automatically.
- User rejected an event log and then expanders; cards contain RTT, retransmissions and ACKed send/received rate charts side by side.
- Show first-observed and closure-detected times, rather than claiming exact TCP creation/close timestamps on both OSes.
- Proposed defaults: membership refresh every two seconds; nominal one-second sampling with actual elapsed rates; retain the newest 100 closed cards per target, while retaining every currently open card. Keep existing per-card 600-sample/ten-minute chart limits. No new settings UI.
- Discovery covers connections observed in successful snapshots, not every connection that briefly exists between polls. The grouped list count reflects its last Refresh; the open target updates automatically.

## Current state

- `src/connection_monitoring.rs` lists individual `Entry` values, resolves names four at a time and filters addresses/ports/program names. Parent session generation rejects callbacks after Back/new selection.
- `src/connection_monitoring/monitoring.rs` owns one entry, one chart history, cancellation token and stream. A terminal error freezes the screen. Charts are vertically stacked.
- `src/tcp_statistics/worker.rs` runs one blocking collector per connection with a global four-permit lifetime budget. Calling `watch` per card would permanently queue connection five while the first four remain open.
- `src/tcp_statistics/{windows,linux}.rs` provide authoritative snapshots, verified native keys and persistent `Session` collectors. Windows Session Drop restores leased EStats flags and must stay off iced. Linux PID enrichment remains in `connection_monitoring/connections/linux.rs`.
- `history.rs` already handles missing metrics, counter resets, gaps and bounded data. `charts.rs` already has numeric axes and viewport clipping.
- Windows Session::sample currently calls verified twice, each time enumerating the full address-family table: N sampled connections among M system rows require O(N × M) row processing per round. Graph::update rebuilds retained series and axes. These are verified cost structures, not measured responsiveness results.
- `src/tab_manager/tests/screenshots.rs` generates isolated list/active/idle/missing/closed monitoring screenshots.
- Working tree was clean at exploration. Installed airstrike guides and minimap/iced skills are available.

## Target state

- List rows represent remote `SocketAddr` targets (IPv6 scope included) and show open connection count and compact program summary. Grouping and filtering are computed in update, not by native work in view. Search remains case-insensitive across member local/remote addresses, ports and names; a matching member keeps its whole target row visible and the count remains the full target count.
- A target detail child reconciles authoritative snapshots by full native `Key`, never by PID/name or endpoint tuple alone. A reused tuple is a separate card with a fresh baseline. Different local addresses, PIDs and programs can share one target.
- Rows without a verified key remain visible as current "Identity unavailable" cards, contribute to counts and never sample. They have no claimed cross-snapshot lifetime continuity or exact first-observed lifetime time; replace their current metadata on refresh. If a verified key later appears, create a fresh tracked card. Do not retain unverified disappeared rows as supposedly verified closed histories.
- Persistent native sessions live in a fixed-size worker service, with bounded queues and round-robin due work, rather than one permanently occupied worker/permit per card. Scheduling permits progress beyond four connections/tabs while native calls return; blocked Windows calls can delay their worker and lease operations on other workers. Each connection has at most one native operation in flight. One-second samples and two-second membership polls are nominal intervals, not guarantees under saturation.
- The target child receives timestamped membership/lifecycle/sample updates, owns bounded histories and cards, and cancels all its service registrations on Back/drop. Switching tabs keeps collection running.
- Each card header shows local endpoint, program/PID fallback, Open/Closed status, first observed time and closure-detected time when applicable. Collection failures are separate from transport status. Three equal-width charts share a row underneath; the target owns the vertical scroll area.

## Constraints

- AGENTS.md §§2–8, 11–14: Rust/iced, no new dependencies or runtime requirements, no registry/README/AGENTS changes, scoped implementation and standard validation.
- Existing task-specific approval for focused native Windows/Linux bindings remains confined to native backends. GUI, DTOs, scheduling and chart code remain safe Rust; preserve `#![forbid(unsafe_code)]` in the GUI module.
- Follow installed iced skill and `C:/Users/Luca/.codex/guides/ICED.md`: state-owned tasks, mapped child messages, calculations in update, declarative view. Preserve existing search and process helper behavior.
- Native calls and Windows cleanup run on worker threads. Cancellation cannot terminate an in-flight Windows API; invalidate GUI generation immediately and perform cleanup after it returns. Do not promise hard native deadlines on Windows.
- Preserve existing native lifetime verification, IPv6 scopes, EStats lease/refcount behavior, metric meanings and unavailable-versus-zero distinction.
- No arbitrary active-card cap that silently excludes connections. Bound closed retention, per-card histories, scheduling threads, channels and pending work; slow collection may reduce actual sample frequency, never cause overlapping/catch-up work.
- Fixed worker counts do not bound per-connection native resources: each Linux Session owns a Netlink socket. Descriptor/resource exhaustion remains a collection error, not evidence that the transport closed. Windows open/Drop currently hold the process-wide lease mutex across native operations; fairness cannot overcome an indefinitely blocked native call.

## Out of scope

Aggregate target statistics, inferring which connection replaces another, program-based grouping, UDP monitoring, packet capture/probes, exported logs, persistent history, new configuration controls, event logs and expanders.

## Phases

### Phase 1 — Group connection rows by target

**Goal**: A tested grouping/count/search model is ready for the target list and detail screen.
**Files**: `src/connection_monitoring.rs`, new `src/connection_monitoring/targets.rs`, relevant module tests.
**Steps**:
1. Define a small target/group model using scoped remote `SocketAddr`. Group all non-listener TCP peers with a concrete remote endpoint and nonzero port; retain nonterminal connections even when statistics are unsupported. Exclude unspecified peers/listeners and terminal Closed/TimeWait/DeleteTcb rows from open counts.
2. Derive stable sorted target rows and member-aware search results when snapshots/names/search change. Keep total counts independent of the text filter. Summarize distinct names with PID fallback without doing extra name requests per member.
3. Keep this commit focused on the reusable group model and tests; activate the target list/selection together with the target detail in Phase 3 so no intermediate UI routes a group into the old single-connection view. Reuse this same terminal/eligibility policy in detail reconciliation.
**Exit criteria**: Tests cover multiple programs/local ports under one target, separate remote ports/address families/IPv6 scopes, listener exclusion, count semantics and searches matching one member.

### Phase 2 — Share native collection fairly across connections

**Goal**: Fairly schedule connections without one permanent native worker per connection or a four-registration lifetime cap, subject to native calls returning.
**Files**: `src/tcp_statistics/worker.rs`, `src/tcp_statistics.rs`, new small service/scheduler test files as needed, and a shutdown call in `src/main.rs` after iced exits.
**Steps**:
1. Replace the single-connection lifetime-permit loop with a lazily initialized monitoring-only worker service (initially four native workers), not a generic pool or application-startup redesign. Keep native Session maps local to their assigned worker from open through Drop. Assign each target registration to a worker; workers interleave membership checks and due connection samples in round-robin order across registrations/connections, rather than monopolizing a worker for a whole connection lifetime.
2. Expose a safe async/stream helper so callers do not manage mpsc/oneshot details. Keep at most one pending/due operation per connection and one membership check per registration. Bounded command/result delivery must coalesce obsolete sample work and allow cancellation/terminal cleanup even under consumer backpressure. Control/lifecycle state must remain recoverable when sample delivery is coalesced; sequence gaps reset derived-rate baselines.
3. Use existing native authoritative enumeration for membership and persistent Session::open/sample for collection. Refresh per-target membership at nominal two-second intervals, sharing a snapshot within a worker when several target polls are due together. Name/PID enrichment is a separate async GUI helper concern, never a lifetime matching rule.
4. On cancellation, stop scheduling that registration immediately, reject pending commands/results by registration generation, and drop its sessions on their native worker after in-flight calls finish. No native state is dropped on the GUI or async relay thread. Keep existing overlapping-tab Windows leases valid.
5. Membership and collection are independent: a failed enumeration never marks all connections closed. Apply the shared terminal-state policy from Phase 1; a terminal row, missing key in a successful authoritative snapshot, or native Gone/Replaced closes the old lifetime. A SynSent key that later becomes Established gets an initial eligible collection attempt. Permission/unsupported/protocol/system collection failures leave the observed connection open with a collection-error status; do not retry an unchanged failure every poll. A replacement key receives a new session.
6. Stamp observations/events at acquisition and give each registration ordered revisions. A snapshot acquired before a later terminal observation cannot resurrect that key; retain per-key terminal ordering within the registration, with bounded tombstones tied to snapshot revisions/in-flight work rather than unbounded history. Sample gaps remain distinguishable from lifecycle events. Test out-of-order snapshots as well as late samples.
7. Interleave overdue membership checks with individual sample operations; do not drain an ever-growing sample backlog before refreshing membership. Use bounded work turns and skip missed ticks. Test expensive returning samples with a continuously due backlog: every ready registration must still receive membership checks, and queued samples must not prevent cancellation. A target remains assigned to one worker initially; measure a busy single-target case rather than assuming four workers accelerate it.
8. On application exit, request worker shutdown and join after iced returns so native sessions are dropped before process termination. This is a focused shutdown hook, with no startup redesign. In-flight Windows calls can delay shutdown; do not claim forced cancellation or a hard exit deadline.
**Exit criteria**: Deterministic fake-backend tests prove sampling progress for >4 connections and >4 target registrations when calls return, membership progress under expensive sample load, cancellation/cleanup thread ownership, slow/blocked-consumer behavior, no operation overlap, fair work selection and no false closures on failed enumeration. Injected native resource exhaustion yields collection errors while membership/counts remain intact.

### Phase 3 — Follow target membership and render compact cards

**Goal**: A selected target follows current and new connections in a compact card view.
**Files**: `src/connection_monitoring/monitoring.rs`, new `src/connection_monitoring/monitoring/card.rs` if useful, `src/connection_monitoring.rs`, `history.rs`, `charts.rs`, `connections.rs`/`process.rs` only for existing helper reuse.
**Steps**:
1. Activate the grouped list and replace entry selection with target selection, retaining Refresh/search/list errors and empty states. Change the child from one entry to target membership plus keyed cards and current unverified cards. Resolve names once per PID concurrently, with scoped registration/request generations so stale name results cannot overwrite a newer PID lookup. Keep PID fallback until resolved; connections without PID remain visible.
2. Add a card exactly once for each native lifetime, keeping first observation time. First accepted sample starts the metric baseline. A replacement key creates a new card even if tuple/PID/name matches; never splice rates or chart lines between lifetimes.
3. Freeze a closed card's history, record detection time once, clear active scheduling, and retain the newest 100 closed cards. Open cards are never evicted. Reconcile only successful snapshots using the shared terminal policy and ordered observations; do not treat a query timeout/error as closure. An already-terminal key cannot be reopened by a late snapshot. When no connections remain, keep the target view and polling active with count zero.
4. Use monotonic time for durations/charts and captured wall time for displayed observation timestamps; use the existing mail-parser DateTime timestamp/format support for explicit UTC times without another crate. Show explicit observed/detected labels. Keep transport status and collection failure separate.
5. Render a target heading/count and Back button. Stack compact cards vertically; put header metadata/status/times above a single row of RTT, retransmissions and ACKed send/received charts. Reuse axis labels/units, legends, gaps, nonzero domains and clipping. Validate the existing 1150x700 minimum window and 1400x850 normal window from main.rs; use a horizontally scrollable chart row if necessary rather than stacking the three charts or making labels unreadable.
6. Map child tasks through the parent's existing session guard. Back refreshes the grouped list and cancels registration; tab switching keeps collection going; closing a tab cancels all that target's work.
7. On Linux, carry snapshot Entry/inode data through the existing connections/linux.rs::with_pids helper on blocking enrichment work before calling process::name. Native Linux rows have PID None, so name lookup alone cannot populate programs. Return enrichment by registration/native key/request generation; failure or lateness never changes membership or overwrites a newer lifetime. Test newly discovered Linux connections, missing PID visibility and late enrichment.
8. Update only the affected card's history and prepared graphs when its sample arrives; a membership/name update must not rebuild every card's series. Closed cards keep their final prepared graphs unchanged. Do not assume renderer clipping avoids construction/layout costs for the complete card column.
**Exit criteria**: State tests cover new/closed/replaced lifetimes, zero-connection waiting, errors, name races, Linux PID enrichment, retention, Back/close cancellation and stale events. Verify unaffected and closed graph revisions stay unchanged after another card's sample. No expanders or log appear.

### Phase 4 — Verify lifecycle, scheduling and presentation

**Goal**: Grouped monitoring works on Windows/Linux and remains readable with many cards.
**Files**: relevant backend/service/GUI tests, `src/tab_manager/tests/screenshots.rs`, `screenshots/connection-monitoring*.png`, this minimap.
**Steps**:
1. Add deterministic screenshots for grouped targets, several active/closed cards, mixed collection errors/missing metrics, zero current connections and minimum-width horizontal chart layout. Review charts, status/times, count and viewport clipping.
2. Live checks create >4 loopback connections to one target, close/reopen with new local ports, and verify independent keys/cards/counters/counts. Test multiple target registrations and duplicate monitoring tabs for lease cleanup. Run Linux checks in WSL and elevated Windows EStats checks separately; report permissions limitations accurately.
3. Measure a representative Windows load with hundreds of connections to one target, recording connection/system-table counts, actual sample intervals and membership discovery delays. Compare with the small case; report hardware, permissions and any inability to perform the load check. Preserve lifetime verification. Optimize full-table verification only if measured costs justify a scoped backend change; do not remove checks speculatively or claim nominal cadence under saturation.
4. Exercise a deterministic GUI fixture with 200 active cards holding 600 samples each plus 100 retained closed cards. Measure update/layout responsiveness, scroll through the cards and exercise Back at normal/minimum window sizes; report observations separately from screenshots. Start with per-card-only updates and frozen closed graphs; add viewport/layout optimization only if this workload demonstrates a need.
5. Run cargo fmt --check, cargo check, meaningful scheduling/state/backend/history tests, relevant full suite and clippy. Existing unrelated clippy warnings are not cleanup scope. Verify bounded history/queues, fair scheduling for returning calls, no per-connection OS thread growth, and that Back/close frees registrations. Explicitly record native-call and resource-exhaustion limits.
6. One commit per phase, update checklist after review. Dispatch-loop is not installed in the current skill catalog; if execution is approved here, use the same direct phase execution/review approach as the preceding minimap unless that skill becomes available.
**Exit criteria**: Checks pass or external limitations are explicitly recorded; screenshots are reviewed; implementation respects the no-log/no-expander card design and automatic target membership.

## Critique log

Round 1 — 2026-12-03: review confirms minimap scope and the narrowly scoped lazy fixed-worker approach. Addressed all findings:

1. High: keyless rows now remain visible/countable as current unverified cards, with no sampling or invented lifetime continuity.
2. Medium: list counts and detail membership share a terminal-state policy. Handshake-to-Established transitions permit the first eligible collection attempt without repeatedly retrying unchanged permission/unsupported errors.
3. Medium: acquisition timestamps, ordered revisions and bounded terminal ordering prevent stale snapshots from reopening a closed key.
4. Low: discovery is explicitly limited to observed snapshots; timestamps use First observed/Closure detected rather than promising complete event capture.

Exploration also established that per-card lifetime permits starve connection five. Keep native state on fixed monitoring workers and schedule fairly across all registrations/connections; avoid a generic pool or application-startup refactor. Phase 1 supplies the group model; list routing switches atomically with the target detail in Phase 3.

Expert review — 2026-12-03, applied at user request. Source-based review found the lifetime model coherent; no benchmarks or live experiments were performed in that review. Addressed both medium findings and operational clarifications:

1. Sampling cadence: documented Windows O(N × M) full-table verification cost and single-target worker placement. Added membership-versus-sample scheduling rules, expensive-operation scheduler tests and a representative Windows load check measuring actual intervals. Native verification stays intact; optimization is evidence-driven.
2. GUI workload: require updates only to the affected card, frozen closed graphs, revision assertions and a full-history 200-active/100-closed-card responsiveness check. Viewport optimization is conditional on measured need.
3. Progress guarantees now explicitly depend on native calls returning, including the existing Windows lease mutex bottleneck. Linux descriptor exhaustion is a collection failure rather than transport closure.
4. Linux PID enrichment now specifies the Entry/inode-to-with_pids handoff before process-name lookup and generation-checked results.
5. Corrected the installed iced guide path. These changes refine the existing four phases; they add no dependencies or implementation changes.
