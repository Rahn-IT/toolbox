# Phase 1 — Select a running program

Prerequisite: phase 0 capability matrix and picker mock. Exit when clicking a program with no sockets starts watching, concurrent matching instances and verified restarts join the same recording, and address/port changes need no user action.

In src/connection_monitoring/process.rs, extend the bulk process inventory with owner SID/UID, executable identity/path, PID and start marker. Use display name only for the label. Handle access denial, stale lookup and PID reuse. Use an instance-only fallback if the identity is incomplete but a specific instance is verifiable. Poll for new matching instances even with zero established sockets. Avoid launching a PowerShell command per process on each tick.

In connections.rs and connections/linux.rs intersect the selected instances' fd/socket inodes with INET_DIAG results in the supported namespace. Shared descriptors count once, retaining evidence that a selected instance holds one. Missing UID/PID information is unknown coverage. On Windows join the snapshot owner against the selected process lifetime; account for alternate-credential elevation. Keep other programs' endpoints out of session data.

Replace the remote picker in targets.rs and connection_monitoring.rs. Before: Message::Select(SocketAddr) and State::new(remote: SocketAddr). Proposed after: Message::SelectProgram(process::ProgramKey) and monitoring::State::new(program: process::ProgramKey). Declare the concrete key here. Use stable row identities during refresh. Show Program / Instances / TCP connections, keyboard focus and the selected name/path when two labels collide. Start the session immediately with one parent UUID and cancellation guard. No search text or server-selection step.

| Fixture | Expected |
|---|---|
| Zero connections at selection, first socket later | Same session records first sighting |
| Two instances, one executable and owner | All verified sockets shown |
| Same display name, different path or owner | Separate selectable rows |
| PID recycled by unrelated executable | No socket from replacement |
| svchost with multiple service labels | Group at executable scope, no invented service attribution |

Update picker fixtures in src/connection_monitoring.rs and src/tab_manager/tests/screenshots.rs; run cargo fmt --check, cargo check --locked, cargo test --locked connection_monitoring.

During periodic instance discovery revalidate process start marker around the ownership lookup. Add a regression for two owner identities and a shared-host process. Preserve selection if one instance stops and another subsequently starts. Report restricted or foreign namespaces as limited visibility.
