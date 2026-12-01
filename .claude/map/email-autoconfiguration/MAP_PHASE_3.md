# Phase 3: approved credential requests and TCP reachability

Prerequisites: phases 1–2 backend passes; user explicitly approved optional passwords with an additional button press displaying destination. Read AGENTS.md, guides and MAP_PLAN.md. Goal: backend enforces one-request credential approval and performs connect-only socket checks. UI overlay arrives in phase 4.

## Changes and files

Add `src/email_autoconfiguration/credentials.rs`, `tcp.rs`; update `http.rs`, `discovery.rs`, `report.rs` and root declarations. Keep credentials backend and overlay helpers together if small; avoid a generic auth framework. No extra dependency.

1. Introduce a private secret owner in credentials.rs with no Debug/display/serialization implementation. GUI State will own it until Clear/new run/close; each approved request takes a short-lived copy. Report and backend completion events never contain passwords or Authorization headers. Username is independently editable; requests bind to its current value. Test snapshots contain only dummy placeholder strings, never input secrets.
2. Model pending and consumed approval as data, not a per-origin bool. Proposed contract:

```rust
// Constructor runs only after a matching explicit UI approval.
// Fields private; no Clone on the consumed approval permit.
pub(super) struct Approved {
    run: u64,
    request: u64,
    username: String,
    url: reqwest::Url,
}
```

Before: phase-2 Report has unauthenticated pending challenges. After: update code removes the pending request before producing a one-shot permit, checks run/request/username/exact URL still match and submits exactly one request. A duplicate approval finds no pending request and does nothing. Changes to target/username invalidate open overlay and permit. A retry of rejected credentials must create a new pending request/explicit approval; no automatic retry.

3. Credential transport only supports HTTP Basic over verified HTTPS and a supported challenge. Never send preemptively, on HTTP, for NTLM/Negotiate/Bearer-only challenges, or automatically at redirected URL. Reconstruct the approved method/body from validated metadata. Approval only grants its displayed request, not both POX/MobileSync/DAV on the same origin. On any redirect strip Authorization, record destination, continue only unauthenticated within bounds; a new credential-bearing request requires a new overlay approval even for the same host. Preserve discovery mailbox separately from login username.
4. Each approved branch has 15s network deadline and at most 5 unauthenticated continuations; request incl body 5s, 1 MiB, shared 8-operation ceiling. Separate 32 credential-request budget per run; time awaiting humans does not count. Preserve prior source evidence and request attempts when authenticated response arrives. 401 means this request rejected credentials; 403 means access denied, not necessarily wrong password. Display TLS/transport failures without treating them as authentication failures.
5. `tcp.rs`: resolve candidate hosts through crate::dns::system_lookup, retain A/AAAA addresses and resolution errors. One probe per exact SocketAddr, associated back to every candidate/source. Max 256 admitted sockets per run, deterministic order. `tokio::net::TcpStream::connect` wrapped in 3s timeout; immediately drop stream. Outcomes Connected, Refused, TimedOut, Failed with typed/contextual error data. No read, write, greeting, STARTTLS or TLS handshake. Never probe SRV target dot, invalid host/port or metadata without a validated endpoint. Reports show each family separately and can say partially reachable.
6. Include public discovery TCP within public deadline; newly found sockets after approved retry use that retry deadline or a clearly separate bounded TCP follow-up. Dedup across phases and keep prior probe results without dropping source declarations. Cancellation stops scheduling and drops active futures/secrets; cancellation does not promise rollback of a request already sent.

## Spot checks

| Action/fixture | Expected |
|---|---|
| Challenge but no password | visible skipped-needs-password; zero authenticated requests |
| Open/cancel approval | zero authenticated requests |
| Approval twice same run/request | exactly one authenticated request |
| Changed run/username/URL | old approval rejected |
| Redirect after Basic | next request has no Authorization |
| Second schema on same origin | independent explicit approval required |
| TLS certificate failure | no credentials transmitted |
| Shared socket in three sources | one connection, three retained configurations |
| Local listener observes bytes | EOF, zero application payload |
| IPv4 success/IPv6 failure | per-address outcomes; partial status |

## Verification / exit

Use local Tokio listeners. Add a rustls test server using existing tokio-rustls and small embedded test-only cert/key DER fixtures; no runtime files or new certificate-generator crate. Dedicated test client can trust only fixture CA; production builder must keep normal validation and cannot enable invalid certificates. Assert no auth on HTTP, failure on untrusted TLS, exact destination binding and header stripping with fake credentials. Use deterministic closed listeners for refusal; test timeout mapping without relying on unreachable public IPs.

Run `cargo fmt --check`, `cargo check --locked`, `cargo test --locked email_autoconfiguration`, `cargo clippy --locked --all-targets`. Exit: bounded one-shot approved requests and connect-only probes tested. Do not register UI yet, implement mail authentication/OAuth, share analyser's protocol-probing State, or persist secrets.
