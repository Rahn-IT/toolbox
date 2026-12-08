# Reset source feasibility, 2026-12-08

## Windows 10.0.26300

Microsoft-Windows-TCPIP provider 2f07e2ee-15db-40f1-90ef-9d7ba282188a advertises schema v0 events 1183 (setup failed after receiving reset), 1184 (connection terminated after receiving reset), and 1479 (reset sent). Their templates include a TCB and endpoints. Provider availability alone does not establish process attribution.

The medium-integrity sandbox account could read the manifest but could not start a logman trace (access denied). Outside the sandbox the temporary ETW session succeeded. Its name was unique, it was stopped after the fixture, and the temporary ETL was removed. Keyword mask 0x9400000000, level 5. No persistent tracing settings.

| Fixture | Result |
|---|---|
| IPv4 loopback, disposable client/server processes | 1033 connection completion had the client PID; 1017 accept completion had the server PID. Both 1043 disconnects carried the expected owners. |
| IPv6 loopback, separate processes | Same owner-bearing events on both ends. |
| Orderly shutdown, both families | Both clients observed EOF. No matching direction-specific reset events. |
| Linger-zero followed by TcpClient.Dispose, both families | Clients also observed EOF. This variant did not establish reset ground truth. |
| Positive abort control, both families | Client sent a byte, server read it, set linger-zero and closed the underlying socket directly. Both clients reported WSAECONNRESET (10054); each loopback port had one 1479 send and one 1184 receive event. Neither reset payload contained ProcessId. |
| Half-close with unread client byte, both families | The clients returned 10053 and both event pairs appeared. A shutdown call alone is insufficient ground truth for a graceful close; use the verified EOF controls above. |
| Cold attach / long-held pooled socket | Owner-bearing connect events predate capture. No verified reset join. |
| Lost buffers, rapid tuple/TCB reuse, source restart | Unverified. Invalidate join caches after loss; no production reset labels until the correlation gates pass. |

## Linux

Read-only inspection in WSL2, kernel 6.18.58.1-microsoft-standard-WSL2, uid 1000. ss was installed. Neither tcp_send_reset nor tcp_receive_reset event format was readable via /sys/kernel/tracing/events/tcp; the alternate debugfs send-reset path was also unavailable. No tracefs mount or privilege change was attempted. This establishes a limited-coverage desktop case; it does not establish kernel-wide tracepoint absence.

| WSL2 fixture | Evidenced capability |
|---|---|
| IPv4, IPv6; setup, established and cold attach | Trace metadata unavailable at tested privilege. Direction, owner and loss reporting remain unverified. |

Expose polling and coverage independently of trace availability. Validate startup on an already-open socket, short-lived connections, rapid reuse, simultaneous unrelated connections, event loss, permissions and termination before allowing an attributable reset label in the shipped module.
