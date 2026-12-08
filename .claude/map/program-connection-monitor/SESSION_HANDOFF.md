# Program connection monitoring handoff

The Toolbox is a single Rust/iced executable. This local MAP plans a program-first TCP monitor for occasional overnight connection loss. An operator selects a program, leaves Toolbox running and reviews timestamped events the next morning. Start in MAP_PLAN.md, then read the current phase sheet. Baseline checkout reviewed: e756479. Application behavior is unchanged by the planning work.

| Phase | Deliverable | Status |
|---|---|---|
| 0 | Reset evidence and workflow fixtures | Six fixtures rendered and visually inspected. Use polling-only labels until per-socket reset attribution is demonstrated. |
| 1 | Program-first selection and instance tracking | Pending |
| 2 | Lifetime-safe events and sampling | Pending |
| 3 | Bounded overnight history | Pending |
| 4 | Click-through review and overnight trials | Pending |

The existing endpoint picker now opens a live diagnostic panel. Ping runs every five seconds, fresh TCP handshakes run on observed disappearance (coalesced), and a held TCP socket with OS keepalive can be started per endpoint. The UTC event timeline records observed process changes, adapter and endpoint route changes, power observations, sampling gaps and probe results. Select a row for the surrounding minute of ping samples. Run `cargo test --locked connection_monitoring` and the ignored `generate_connection_monitoring_screenshot` fixture. The program-first picker and verified application reset attribution remain separate milestones.

The test-only layout in `src/connection_monitoring/preview.rs` renders the program picker, empty recording, morning event list and lifetime detail, including the polling-only variants. Run `cargo test --locked --offline render_overnight_preview -- --ignored` to regenerate the PNGs in `previews/`. The simulator exercises selection of a program with zero sockets and one-click entry into both kinds of event. These are synthetic data at 1150 × 700 logical pixels. Production integration, live monitoring and an overnight trial are separate milestones.

On Windows build 26300 the installed TCPIP manifest describes event 1183 as a received reset during connect, 1184 as termination on a received reset, and 1479 as a reset sent. All three expose a TCB and endpoints. The payloads omit the socket owner's PID. Versions of 1017, 1033 and 1043 expose TCB, ProcessId and ProcessStartKey. This local schema check establishes a candidate join, with runtime validation still required before presenting a live reset for a selected program.

First action: read AGENTS.md and MAP_PHASE_0.md. Recheck installed provider schemas. Use separate disposable client/server processes to supply independent ground truth and evaluate local send, remote reset, setup failure, graceful close and attachment to an existing pool. The local Windows manifest inspection and FOSS inspection are design evidence only. Windows and Linux runtime capture, elevated coverage, 24-hour retention, overhead and operator usability all remain to be demonstrated. A platform can proceed in clearly labeled polling-only mode.

Design review closed the following gaps: wrong-owner attribution across socket reuse, reset during setup conflated with established termination, silence mistaken for failure, missed event batches, late arrivals after Stop, disappearing sockets hidden by a reset-only filter, and bounded memory for churn. See the master plan's review log. Monitor settings and SQL server configuration do not need changing.

Use goon.yaml for key source files, style/workflow and commands. cargo fmt --check and cargo check --locked --offline passed on the review checkout. Run platform tests on the platform they cover. At handoff record completed fixtures, executable verification commands and outstanding capabilities. Keep milestones and review notes local.
