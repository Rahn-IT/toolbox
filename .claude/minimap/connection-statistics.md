# Minimap: Click a connection to monitor TCP statistics

**Slug**: connection-statistics
**Created**: 2026-12-03
**Status**: Superseded at user request. Monitoring implementation removed; native collectors and initial list retained. Do not execute this plan.

## Checklist

- [x] Phase 1 — Define the session model and verify chart integration
- [x] Phase 2 — Collect Windows per-connection statistics
- [x] Phase 3 — Collect Linux per-connection statistics
- [x] Phase 4 — Connect row selection to the monitoring screen
- [x] Phase 5 — Render time-series charts and verify the complete flow

## Goal

Clicking a row in Connection monitoring switches that tab from its connection list to a dedicated monitoring screen for that connection. Collect OS statistics for one connection at a time and show estimated RTT, retransmissions, and sent/received byte rates as live charts. Do not send probes or alter the connection's traffic. Windows and Linux share the GUI and sample/history model, with conditionally compiled OS helpers.

## Confirmed decisions

- User: one connection at a time; the screen switches entirely to the monitoring view.
- User: charts cover RTT, retransmissions, and sent/received byte rates.
- User approval, 2026-12-03: the reviewed plan, target-specific `windows-sys`/`libc` bindings, and small, focused unsafe native-call boundaries on both Windows and Linux are authorized. This is a task-specific exception, not a change to AGENTS.md or permission for unsafe GUI, model, chart or response-parsing code.
- User: use `https://github.com/QuistHQ/iced_aksel` instead of hyozu, from its normal/default Git branch without a `rev` or tag pin. Declare `iced_aksel = { git = "https://github.com/QuistHQ/iced_aksel" }`. Keep Cargo.lock normally; its resolved commit is not a manifest pin.
- Proposed initial constants: sample once per second, retain at most 600 samples and evict samples older than ten minutes. Actual elapsed monotonic time, not an assumed one-second interval, determines rates. No configuration UI in this feature.
- Back to connections stops sampling and returns to a refreshed list. A closed connection retains its final chart history until Back. Switching Toolbox tabs does not stop sampling; closing the monitoring tab does.

## Current state

- `src/connection_monitoring.rs`: shared `Entry { local, remote, state, pid }`, `State`, messages and a manually refreshed table. Rows are containers, not buttons. Name lookups run concurrently once per distinct PID, with an abort-on-drop task and run-number stale-message protection. The Program column falls back to PID while a name is unavailable.
- `src/connection_monitoring/connections.rs`: Windows uses hidden PowerShell `Get-NetTCPConnection` with JSON. Linux parses `/proc/net/tcp` and `tcp6`; `connections/linux.rs` resolves inodes to a single PID and then discards the inode. Neither listing helper collects detailed statistics.
- `src/connection_monitoring/process.rs`: preserve the existing friendly Windows description/service-name lookup and Linux executable-name lookup. Do not confuse service candidates or PIDs with socket identity.
- `src/tab_manager.rs`: module update/view mapping already exists. Its subscriptions only include the selected search/analyser/autoconfiguration tab; a selected-tab-only subscription would unintentionally pause the new collector when switching tabs.
- `src/main.rs`: attempts Windows elevation at startup, but an elevation failure can leave the application running without it. Collector permission failures must be explicit.
- `src/tab_manager/tests/screenshots.rs`: isolated connection-monitoring screenshot generator already exists.
- `Cargo.toml`: iced 0.14.0, Tokio, serde/serde_json, thiserror, futures-util and tokio-util already present. No native TCP statistics dependencies are declared.

## Target state

### Shared interface and identity

- Keep `src/connection_monitoring.rs` as the TEA parent, using a local screen enum for List/Monitoring and `.map()` for a child monitoring cell. Preserve the existing list/name-lookup behavior.
- Add `src/tcp_statistics.rs` and cfg-specific `src/tcp_statistics/windows.rs` / `linux.rs` as the GUI-independent OS interface. Define a concrete shared `Key`, `Sample`, metric availability, and typed errors (permission denied, unsupported, gone/replaced, timeout, protocol/OS error). Use concrete cfg-selected implementations, not a speculative backend/plugin trait hierarchy.
- A key includes address family, scoped local/remote socket addresses, and native lifetime evidence. State and display name are not identity. PID is optional attribution, not the primary socket identifier.
- Capture lifetime evidence with the list snapshot, before a user can select the row: Windows native connection creation timestamp; Linux Netlink socket cookie. The native snapshot is authoritative for endpoints, state and lifetime identity. Enrich those rows with PID/name information afterward; never graft a fresh token onto a separately captured old PowerShell or /proc row. Metadata acquisition does not enable EStats or start statistics polling. Keep it bounded to one native metadata snapshot per list refresh, not one process per row. Preserve each interface/scope identifier for IPv6 link-local addresses.
- If a row cannot be assigned unambiguous lifetime evidence, show the monitoring screen with a short unavailable status; do not silently attach to the same tuple's current replacement.
- At selection, revalidate the captured token. Linux requests use the cookie. Windows checks tuple/PID/creation time before and after each EStats read and discards a sample if identity changed. Stop on closure/replacement; never auto-follow reused ports or PIDs. Stay within the current network namespace/compartment; do not guess across contexts. Windows EStats setters identify a tuple, not a lifetime token: pre/post checks detect replacement but cannot make the setter atomic. Do not promise that this API eliminates the narrow setter-versus-replacement race.
- Every monitoring run has a session generation independent of the list/name `run`. Ignore stale samples and completion messages after Back, replacement or tab close.

### OS collectors

- Windows: use `GetExtendedTcpTable` native lifetime metadata and IPv4/IPv6 `GetPerTcp[6]ConnectionEStats` / `SetPerTcp[6]ConnectionEStats`. Enable only Data and Path groups for selected, verified connections. Check `EnableCollection` and status before reading dynamic buffers. Collection flags are shared per connection: maintain a minimal in-process lease registry keyed by verified lifetime, with Data/Path reference counts and original flags. Only the last Toolbox lease may restore flags originally disabled, after identity revalidation. Never disable flags already enabled before Toolbox's first lease. Cleanup and the registry operate on backend workers, not the GUI thread. External tools do not participate in Toolbox leases; restoration is best effort outside this process, and the OS exposes no ownership token. Do not interpret invalid/disabled buffers as zero.
- Linux: use `NETLINK_SOCK_DIAG` / `INET_DIAG_INFO` for the selected socket, with tuple/cookie identity and both AF_INET and AF_INET6. Parse length-checked attributes and native-endian UAPI fields in safe Rust. Check sender, message sequence, multipart termination, errors, truncated data and socket timeouts. Never open or duplicate another application's socket descriptor.
- Keep native calls off the iced thread. Back/close invalidates the GUI generation and requests cancellation immediately. Keep the native session and cleanup on its backend worker: a timeout/abort cannot terminate synchronous Windows EStats calls, so Windows cleanup occurs after any in-flight call returns. Bound outstanding native workers with a shared finite permit budget (initially four), retaining a permit until the worker really exits; repeated Back/select must never spawn unlimited abandoned workers. Waiting for a permit is asynchronously cancellable and displays a short waiting status. Bound output channels and avoid blocking a worker forever on a dropped/slow UI consumer. Linux socket/poll deadlines provide stronger cancellation guarantees. No forced thread termination.
- Keep the existing cfg-selected listing helper interface and program-name lookup. Change enumeration internals only as needed for an authoritative native identity snapshot; preserve Linux's lowest-visible-PID enrichment. `Get-NetTCPConnection` cannot provide the requested detailed metrics; do not replace per-connection metrics with process/global counters or invoke Add-Type/C#/PInvoke.

### Samples, history and charts

- Sample timestamp is a monotonic acquisition time. RTT is a `Duration`/optional gauge; normalize Windows milliseconds and Linux microseconds. Label the chart Estimated RTT (ms): this is the OS TCP estimate, not an ICMP measurement or evidence of fresh traffic on an idle connection.
- Retransmissions use a cumulative retransmitted-segment counter (Windows `PktsRetrans`, Linux `tcpi_total_retrans`). Plot per-interval increments explicitly labeled segments per sample interval; preserve cumulative values in the model. Do not label it packet-loss percentage or mix bytes with segments.
- For comparable byte-rate charts, use acknowledged outbound payload and received payload: Windows `ThruBytesAcked` / `ThruBytesReceived`, Linux `tcpi_bytes_acked` / `tcpi_bytes_received`. Label Send (ACKed) and Receive in B/s; these are payload progress, not wire bandwidth. Confirm field semantics and availability in native tests before exposing a series.
- The first sample establishes a baseline and produces no counter-derived rate. Missing fields are unavailable, never fabricated zero. Counter rollback, non-increasing timestamp or acquisition error breaks the baseline/line; resume with a new baseline. Do not infer wrap versus reset ambiguously. Missing samples appear as chart gaps; do not connect through unavailable intervals.
- Use a bounded `VecDeque` history; precompute derived values and chart series/revisions in `update`, following `guides/ICED.md`. Keep `view` declarative. Three chart groups: RTT; retransmissions; Send (ACKed)/Receive byte rates with a legend.
- Use `iced_aksel::Chart`, `State`, linear axes, `PlotData` and line shapes. Use explicit data revisions (`PlotData::version`) so cached geometry refreshes as samples arrive. Avoid copying demo animation/audio dependencies. Render in the normal Toolbox theme and embed any required notices/resources; no web view, external files, plotting process or sidecar.

## Constraints and approved native exception

- `AGENTS.md` §§2–8,11–13: Rust, single executable, portable shared model, minimal dependencies, no registry, no unapproved unsafe code, no README/AGENTS edits, standard Rust checks. The user previously rejected netstat2; do not reintroduce it.
- `C:/Users/Luca/.codex/skills/iced/SKILL.md`: child-owned state/messages/tasks, parent mapping, existing iced architecture rather than broad rewrites.
- `C:/Users/Luca/.codex/guides/ICED.md` and `RUST_STYLE.md`: compute expensive transformations in update; keep OS details and typed errors explicit; use existing file/module naming.
- Conversation: no tooltip/dialog/explanatory-text expansion. Use short status text for actual permission, unsupported-state, acquisition failure or connection-closed outcomes.
- **Approved task-specific exception, 2026-12-03:** `AGENTS.md` §6 says "Do not use unsafe Rust." After clarification that native calls are required on both Windows and Linux, the user approved small, focused Rust FFI in `src/tcp_statistics/{windows,linux}.rs`, with safe public methods, checked buffers, owned OS resources and documented safety invariants. Preserve `#![forbid(unsafe_code)]` in the GUI module. Do not expand this authorization to other modules or edit AGENTS.md.
- **Approved, not yet added:** target-specific `windows-sys` (only required IP Helper/WinSock/foundation features) and `libc` for Linux Netlink socket syscalls/constants. These supply ABI bindings rather than a new connection-listing framework. The selected iced_aksel dependency is also authorized; its normal transitive graph still needs a license/runtime review during the compile probe.
- Native implementation may proceed within this recorded exception once execution is requested. Any additional native dependency, language, runtime requirement or broader unsafe scope requires a new explicit decision; do not substitute C#/PInvoke or unsupported CLI statistics.

## Out of scope

Multiple simultaneous monitored connections, packet capture, eBPF/ETW drivers, modifying keepalive/timeouts, sending probe traffic, process-global counters, DNS/reputation lookups, export/persistence, charts for every OS counter, pause/configuration controls, broad iced migration, netstat2, changes to service attribution.

## Phases

### Phase 1 — Define the session model and verify chart integration

**Goal**: A shared statistics/history contract and a compiling iced_aksel chart seam exist without changing live collection behavior.
**Files**: `Cargo.toml`, `Cargo.lock`, `src/main.rs`, `src/tcp_statistics.rs`, `src/connection_monitoring/history.rs`, `src/connection_monitoring/charts.rs`.
**Steps**:
1. Honor the approval gate; preserve any existing uncommitted changes. Record the native decision before subsequent backend phases.
2. Add iced_aksel using its default Git branch with no manifest revision/tag. Compile an actual `Chart` into our iced `Element` with our renderer/theme; check `cargo tree -d` for incompatible duplicate iced families. Do not upgrade iced or add a compatibility fork automatically if it fails.
3. Define identity/sample/error/counter-availability types and bounded history with monotonic timestamps, baseline/delta/rate rules and explicit gaps. Add tests for first sample, irregular intervals, unavailable values, counter decreases and retention.
4. Review the resolved normal dependency graph and MIT notices; keep everything linked/embedded. The inspected upstream revision is research evidence only, not a requested pin.
**Exit criteria**: fmt/check and history tests pass; chart seam compiles against Toolbox's existing iced family; native dependencies/unsafe strategy are explicitly authorized before Phase 2.

### Phase 2 — Collect Windows per-connection statistics

**Goal**: An arbitrary existing IPv4/IPv6 connection can be identified and sampled through EStats, with correct permissions and cleanup.
**Files**: `Cargo.toml`, `Cargo.lock`, `src/tcp_statistics.rs`, `src/tcp_statistics/windows.rs`, `src/connection_monitoring.rs`, `src/connection_monitoring/connections.rs`.
**Steps**:
1. Add only approved Windows binding features. Implement buffer sizing/alignment, address/port conversion and owned-resource cleanup behind a safe interface.
2. Produce authoritative list rows with endpoints, state, PID and creation-time identity from the same native snapshot, without collecting statistics. Preserve the existing friendly-name helper. Treat missing/ambiguous identity as unavailable; revalidate before EStats enable/read and after each read. Test IPv6 link-local scopes, including otherwise identical addresses on different interfaces.
3. Implement Data/Path collection, verified EnableCollection reads, optional metrics, elapsed baseline and permission/unsupported/gone errors. Never query SIO_TCP_INFO using a socket owned by another process or create a substitute connection.
4. Implement the per-lifetime in-process collection lease and last-release restore policy. Test two Toolbox sessions sharing a connection, both stop orders and partial Data/Path initialization failures. Verify that native cleanup never runs on iced's thread and that permits remain held through in-flight calls after GUI cancellation. Acknowledge external observer and non-atomic setter limitations. Confirm non-admin startup still lists connections and reports monitoring permission failure clearly.
5. Test owned loopback IPv4/IPv6 traffic, counters/units, an exited connection, tuple reuse, disabled collection and permission errors. Separate tests needing elevated OS access from pure tests; retry sandbox-denied tests through normal escalation.
**Exit criteria**: Successful live Windows samples for both families; no arbitrary process handles/registry/sidecars; detected connection replacement and invalid buffers cannot enter history; shared-lease cleanup and bounded-worker cancellation verified without promising forced native-call termination.

### Phase 3 — Collect Linux per-connection statistics

**Goal**: The same shared sample API works for existing IPv4/IPv6 sockets under Linux/WSL.
**Files**: `Cargo.toml`, `Cargo.lock`, `src/tcp_statistics.rs`, `src/tcp_statistics/linux.rs`, `src/connection_monitoring/connections.rs`, `src/connection_monitoring/connections/linux.rs`.
**Steps**:
1. Add only the approved Linux binding dependency. Isolate unsafe syscall boundaries; decode Netlink/TCP_INFO using checked byte slices and reported message/attribute lengths.
2. Produce authoritative list rows from one bounded Netlink snapshot containing cookie, tuple, state and inode together; preserve native interface/scope identifiers. Enrich those rows using the existing inode-to-lowest-visible-PID helper. Do not join cookies onto independently captured /proc rows. Remove now-unused table parsing rather than retain a legacy enumeration fallback.
3. Query the selected cookie; validate kernel sender, family, scoped endpoints, namespace context, sequence and response errors. Handle unavailable trailing TCP_INFO fields without inventing compatibility values. Close descriptors on every exit and use bounded receives.
4. Run loopback traffic/PID/identity checks in the available Debian WSL. Exercise both IP families, disappeared/replaced sockets, malformed/truncated messages, optional fields and counter semantics. Include deterministic fixtures for two link-local sockets distinguished by interface, even if a live multi-interface scope setup is unavailable in WSL.
**Exit criteria**: Live WSL IPv4/IPv6 metric samples and identity rejection pass; unknown metrics remain unavailable; parser tests and fmt/check pass with no external CLI/runtime dependency introduced on Linux.

### Phase 4 — Connect row selection to the monitoring screen

**Goal**: Clicking one row opens a dedicated monitoring screen and owns one cancellable sampling session.
**Files**: `src/connection_monitoring.rs`, `src/connection_monitoring/monitoring.rs`, `src/tcp_statistics.rs`, `src/tab_manager/tests/mod.rs`.
**Steps**:
1. Wrap current row contents in a styled iced button. Send the captured identity, not a row index, state string, PID or display name.
2. Add List/Monitoring screen state. Show endpoints, program name/PID fallback, short current status and Back to connections. For listeners/unsupported states show a concise unavailable outcome without enabling unrelated statistics.
3. The monitoring child owns an abort-on-drop `Task::stream`, separate session generation and OS session. Acquire at most one sample at a time at nominal one-second intervals; skip missed ticks instead of creating a catch-up burst.
4. Do blocking OS work and RAII cleanup outside iced. Use bounded Linux receives; on Windows, invalidate GUI state immediately but wait for an in-flight call to return before native cleanup. Enforce the finite shared collector permit budget and cancellable permit waits. No selected-tab-only subscription and no redesign of existing DNS workers. Child actions map through the current parent.
5. Back stops collection and refreshes the list. Tab closure/drop cancels collection and cleans up native state. Closing/replacement freezes the existing history with a short terminal status. Existing name messages cannot mutate identity or restart sampling.
**Exit criteria**: State-machine tests cover click, Back, stale samples, errors, tab switching and tab close. Exactly one live session per monitoring module; no reattachment to a replacement connection.

### Phase 5 — Render time-series charts and verify the complete flow

**Goal**: The monitoring screen displays bounded live RTT, retransmission and payload-rate charts using iced_aksel.
**Files**: `src/connection_monitoring/charts.rs`, `src/connection_monitoring/history.rs`, `src/connection_monitoring/monitoring.rs`, `src/tab_manager/tests/screenshots.rs`, `screenshots/connection-monitoring*.png`.
**Steps**:
1. Render three time-based chart groups with labels/units and send/receive legend. Use monotonic elapsed seconds on x, ten-minute maximum age plus 600-sample cap, sensible nonzero empty/flat domains and explicit gaps. Label retransmission increments as segments per sample interval.
2. Update prepared point segments, axis domains and cache revision in `update`; avoid treating unavailable/counter-reset values as zero. Keep raw gauge/counter snapshots distinct from derived chart values.
3. Add deterministic screenshots for active traffic, idle/flat estimates, missing metrics and a closed connection; check readability at the supported minimum window size and normal 1400x850 layout.
4. Run `cargo fmt --check`, `cargo check`, focused/state/backend/history tests, the relevant full suite and clippy. Run elevated Windows integration and WSL checks separately where required. Record any unrun checks accurately.
**Exit criteria**: Live traffic is visible on both OS backends; gaps, terminal status, counter resets and first-sample behavior are correct; screenshots reviewed; validation passes or documented external limitations are surfaced before claiming completion.

## Evidence

- iced_aksel: `https://github.com/QuistHQ/iced_aksel`, inspected default-branch revision `ea9c4916cbe4892e85f4f527a023b095e613d7eb` in ignored `target/iced-aksel-research`. `Cargo.toml`/`iced_aksel/Cargo.toml` target iced 0.14; `LICENSE` is MIT; `iced_aksel/src/plot.rs` documents PlotData/version; `examples/showcase_dashboard/src/line.rs` demonstrates line plotting. Research revision is not a manifest pin.
- hyozu, discarded by user: inspected revision `c6e55f80a47f5505f4ebc5a2ca4ee76691b3e8c3` targets iced 0.15.0-dev and had no license file/manifest license in that checkout. Do not use its code.
- Windows collection/permissions: https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getpertcpconnectionestats and https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-setpertcpconnectionestats
- Windows metric fields/units: https://learn.microsoft.com/en-us/windows/win32/api/tcpestats/ns-tcpestats-tcp_estats_path_rod_v0 and https://learn.microsoft.com/en-us/windows/win32/api/tcpestats/ns-tcpestats-tcp_estats_data_rod_v0
- Linux diagnostics: https://www.man7.org/linux/man-pages/man7/sock_diag.7.html and Linux UAPI `include/uapi/linux/{inet_diag,tcp}.h`; consult current field lengths rather than assuming all kernels provide the newest fields.

## Critique log

Round 1 — 2026-12-03: reviewer read actual monitoring, native-helper and chart code. Scope fits the five-phase minimap; no MAP escalation needed. Addressed all findings:

1. High: EStats flags are shared across sessions. Added a per-lifetime in-process lease/refcount, last-release restoration, partial-initialization tests and explicit best-effort limitations for external tools.
2. High: aborting spawn_blocking does not stop synchronous Windows APIs. Distinguished immediate GUI cancellation from eventual worker cleanup; native state stays off the GUI thread, and a finite retained permit budget prevents repeated selections from spawning unbounded workers.
3. High: separate list and metadata snapshots could graft a new lifetime onto a stale row. Native rows now supply authoritative endpoints/state/token together; PID/name enrichment follows. Also documented the remaining Windows tuple-only setter race rather than promising atomic lifetime binding.
4. Medium: current Linux listing loses IPv6 scopes. Made native scope preservation and distinct-interface link-local fixtures explicit acceptance criteria on both platforms.
5. Low: a sample count is not a time window. Specified ten-minute age eviction plus a 600-sample cap; retransmission chart units now explicitly say segments per sample interval.





## Implementation validation

- `cargo fmt --check`, `cargo check`, and `cargo build` passed.
- Windows regression suite: 390 passed, 17 ignored; native live-listing test passed separately.
- WSL Linux isolated backend/shared-worker harness: nine passed, including real IPv4/IPv6 payload counters, cookie rejection, closed lifetimes, connection listing and PID attribution. Isolated Linux clippy passed.
- All five monitoring screenshot states generated; active and missing-metric views visually reviewed. Numbered axes and viewport clipping verified.
- `cargo clippy --all-targets` completes with existing project warnings; strict `-D warnings` fails on existing warnings. Changed code has only the established module `new` naming convention warning.
- Elevated Windows EStats live tests were attempted and returned typed PermissionDenied in this shell. Actual Windows counter/lease restoration verification requires administrator execution: `cargo test tcp_statistics::windows::tests::live_ -- --ignored --nocapture`.
- Dispatch-loop skill is absent; phases were implemented directly with isolated backend work and lifecycle/UI review. Review fixed shared EStats lease ownership, terminal-event resource retention, timestamp baselines, chart discontinuities, numeric axes and upstream chart viewport overflow.

