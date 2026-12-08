# Phase 0 — Prove what the operator can observe

Prerequisite: the reviewed master plan. Output a capability matrix with OS build/kernel, provider version, privileges, direction, setup vs established, socket owner evidence and loss reporting. Keep separate rows for IPv4/IPv6, cold attach and long-held connections. Save compact findings alongside the plan. This phase can finish with polling-only support on a platform; record the exact missing evidence.

Start at src/tcp_statistics.rs (Key, Identity, Error) and src/tcp_statistics/{windows,linux}/tests.rs. Add isolated, opt-in native probes/fixtures there if needed. No shipped listener in this phase. Keep the executable self-contained. For a live experiment, use a disposable loopback client and server with independently logged local/remote ports and timestamps and positive knowledge of which side requested abort. Cross-check a graceful shutdown, abort before/after establishment, simultaneous unrelated connections, reused endpoints and already-open connections. Probe setup refusal separately from a broken established connection. Inject lost observations and queued delayed records in replay.

Windows: inspect installed manifest schemas (Get-WinEvent -ListProvider Microsoft-Windows-TCPIP). Investigate 1183/1184/1479 and owner-bearing 1017/1033/1043; confirm actual emission, filter overhead, privileges and lifetime identity. Linux: inspect the running kernel's tracepoint formats, socket identity fields, namespace and direction conventions. Test resets without a full socket and events from unrelated execution contexts. Choose a native metadata reader only within approved dependency/unsafe boundaries. If further approval is needed, present evidence and a narrow integration option. Track loss and clean up only resources created by Toolbox. No payload capture, global persistent trace settings or external runtime prerequisite.

Mock three states in the existing iced screenshot fixture style: program list (zero sockets selectable); recording with zero peers; next-morning window. At minimum size, find one 02:14 reset among hundreds of routine closes, identify direction, local port and endpoint, and open the affected lifetime in one click. Test the same task with only polling evidence. Carry revised mock and capability matrix into phase 1.

| Fixture | Expected |
|---|---|
| Incoming RST during SYN | Connection attempt observation if provable |
| Established socket + confirmed received RST | Reset received with timestamp and verified owner |
| Ordinary close; reused tuple belonging to another program | Zero attributed resets |
| Existing connection without owner join | Presence or partial coverage |
| Twelve hours of idle traffic | Quiet charts with sampler coverage separately indicated |

Commands: cargo fmt --check, cargo check --locked, cargo test --locked tcp_statistics. Native live probes are opt-in. Include the OS, test conditions and results for each direction before enabling the label.

Use distinct client and server processes with both ends on loopback. Add a stateless outgoing reset, cold attach to a pooled connection, IPv4/IPv6 on both sides, pointer/tuple reuse across trace loss and known normal close; require zero wrong-owner/direction reports. Record miss counts and observation scope for each test. A reset sent is a wire/stack observation; only a verified termination event with prior established-state evidence qualifies for an established termination.
