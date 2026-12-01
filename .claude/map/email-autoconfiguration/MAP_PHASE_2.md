# Phase 2: public discovery

Prerequisite: phase 1 parser/model/input contracts compile and pass. Read AGENTS.md, guides, MAP_PLAN.md and this doc. Goal: bounded, cancellable unauthenticated discovery collects all public sources with stable provenance. No credentials sent and no UI routing yet.

## Files and changes

- Add `src/email_autoconfiguration/discovery.rs`: orchestrate concrete source functions; no pluggable provider framework. Add `dns.rs`, `http.rs`, `dav.rs`; update root declarations and phase-1 report types as needed. Reuse crate::dns's configured_server, Server::Plain.query and system_lookup; do not alter its DNSSEC or analyser logic.
- Public contract (types are new local types, not claims about existing code):

```rust
pub(super) async fn run(
    target: super::input::Target,
    cancel: tokio_util::sync::CancellationToken,
) -> super::report::Report;
```

Before: only pure parsers. After: one backend run returns source attempts, candidates and credential challenges without holding a password or stopping after the first success. Phase 4 wraps this backend with Task::perform; use bounded futures internally, not detached untracked tasks.

1. Query configured resolver for the eleven SRV owners in MAP_PLAN, DAV TXT owners and MX. Preserve owner, CNAME chain, RCODE and every RR/priority/weight/port/target. Distinguish NXDOMAIN, NODATA, SERVFAIL, timeout and unsupported configured resolver. Never silently substitute Google/Cloudflare. Follow owner CNAME chains up to 5 hops with visited names. A target `.` is disabled and never becomes a socket. SRV target aliases remain visible and are resolved for TCP later; flag nonconforming aliases rather than deleting evidence.
2. DNS-SD TXT: each character-string is a separate key/value pair. Keys case-insensitive, first duplicate within a RR wins with duplicate evidence; preserve RR boundaries. Conflicting path RRs are ambiguous. A path starts with exactly one slash, cannot contain scheme/authority/fragment/controls/invalid percent escapes. It cannot change advertised SRV host/port. Missing path uses well-known. Invalid path remains evidence; never join arbitrary TXT as a URL reference.
3. Build fixed public jobs: HTTPS Autoconfig host and domain well-known, ISPDB domain lookup; HTTP legacy variants as separately labeled insecure sources. Query MX but mark provider-domain inference unassessed (no public suffix facility). Finite common-host guesses: imap/mail ports 143/993, pop/pop3/mail ports 110/995, smtp/mail ports 587/465. Do not infer submission from MX or TCP 25. Preserve guesses even when published configurations exist.
4. With a supplied mailbox, build separate POX/MobileSync POST jobs for HTTPS domain, autodiscover host and every admitted SRV target using its actual port. With domain alone record needs-email and keep other sources running. HTTP autodiscover is GET redirect discovery only, no password/body containing account credentials; no parent-domain walk. Parse HTTP/XML protocol redirects with explicit fresh POST reconstruction for POX/MobileSync, keeping redirect mailbox and auth username separate.
5. DAV: HTTPS domain well-known endpoints and advertised SRV endpoints. `_caldav/_carddav` use HTTP, `_caldavs/_carddavs` HTTPS, always preserve port. Honor valid TXT path. Fetch only discovery path/redirect chain; no PROPFIND or data synchronization. Return discovery evidence, not “DAV verified” for arbitrary 200 HTML.
6. HTTP uses existing reqwest, strict TLS, `.no_proxy()`, `.redirect(reqwest::redirect::Policy::none())`; no cookies/ambient authentication or client certs. Use an owned request description (kind/method/URL/body mailbox/source/ID), not a built request with hidden headers. Reject URLs containing userinfo, unsupported schemes and HTTPS downgrade. Resolve relative redirects explicitly; preserve source chain. 401 Basic becomes a pending challenge; unsupported/missing challenge, 403, 404, server errors and malformed XML are separate statuses. Never log response bodies or server password fields.
7. Enforce shared limits: 8 concurrent operations, 5s request incl body, 1 MiB read cap, 5 redirects per branch, 128 DNS requests, 128 public HTTP requests, 90s public run. Max 256 retained candidates and 256 total socket addresses later; cap metadata text and per-source buffers too. Deterministic source/record/branch admission order and report sort, not completion order. Parse bounded source outcomes then merge in stable order; do not accumulate unlimited pending buffers. Record budget/time/body truncation and omitted counts when known.
8. CancellationToken must select against request/body/lookup waits and stop scheduling follow-ups. A completed Report may retain pending request metadata, never network credentials. Backend need not own UI run IDs; phase 4 associates every returned result with the issuing run.

## Spot checks

| Fixture | Expected |
|---|---|
| Two SRV priorities plus target dot | all evidence retained; dot disabled |
| TXT `path=/dav`, `version=1` | path /dav, not /davversion=1 |
| TXT `//other.example/dav` | malformed, original authority retained |
| Plain DAV SRV port 8080 | HTTP URL on port 8080; no credentials |
| Fast lower-preference source | does not displace slower preferred source |
| 401 Basic / NTLM / 403 | pending challenge / unsupported / access denied |
| XML redirectAddr | new discovery mailbox; login identity unchanged |
| HTTP or XML redirect loop | bounded failure with chain |
| Budget exhaustion/cancel | incomplete/cancelled, no further jobs |

## Verification / exit

Use local Tokio UDP/TCP DNS and HTTP fixtures. Test HTTP logic over localhost plaintext through a test-only request boundary; production credential path still requires HTTPS. Strict TLS policy is tested separately in phase 3 with local rustls. Public-network tests are not required. Run `cargo fmt --check`, `cargo check --locked`, `cargo test --locked email_autoconfiguration`, `cargo clippy --locked --all-targets`.

Do not add dependencies, registry/SCP/PSL/Microsoft 365 account probing, GUI, TCP protocol diagnostics, or change analyser behavior. Exit: all listed sources collected/skipped explicitly, limits/cancellation correct, source provenance survives failures, pending auth descriptions available to phase 3.
