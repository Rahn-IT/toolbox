# Email autoconfiguration

Status: all four phases implemented and automatically verified on 2026-12-01. See SESSION_HANDOFF-02.md for actual code, validation and live manual testing. Original reviewed design and phase documents remain below as execution reference.

## Request and constraints

Given a domain or email address, show every discovered configuration for SMTP submission, IMAP, POP3, CalDAV and CardDAV, plus ActiveSync and EWS when advertised. Preserve overridden alternatives and explain source precedence. Follow the connection analyser's iced architecture and visual style; endpoint verification is only TCP connect and close. A password is optional: credential-dependent discovery is skipped without it. Do not log into mail protocols, send mail, or synchronize data.

Follow AGENTS.md, the installed Rust style guide and iced skill. Rust only, no unsafe, one executable with embedded resources, existing dependencies preferred. No registry access, README edits, database, external scripts or runtime assets. Any additional direct dependency needs explicit approval, even if already present transitively. Working tree was clean at exploration, so no unrelated commit was needed.

## Current state and evidence

- `src/analyse_connection.rs`: State/Message, `new() -> crate::OpenedModule`, `update() -> Task<Message>`, selected-tab Enter subscription, disabled edits while running, centered form and scrollable check tables.
- `src/analyse_connection/check_view.rs`: generic badges and tables; private module and pub(super) helpers. Expose only this module/helpers at crate visibility if reused; avoid a broad UI extraction.
- `src/analyse_connection/port_connectivity.rs`: 3-second TCP helper exists, but surrounding state continues into greeting/TLS/application probes. Use a small independent connect-only implementation in the new module instead of expanding diagnostic workflow coupling.
- `src/dns.rs`: configured_server, Server::Plain.query(Name, RecordType, recursive), system_lookup; existing hickory stack supports required records. Preserve resolver identity, RCODE and empty-answer/error distinctions. System address resolution and explicit configured-server record lookup may differ; report rather than silently substitute a public resolver.
- `src/analyse_connection/http.rs`: bounded reqwest inspector exists but permits invalid certificates and follows only same-host redirects. Do not reuse its transport for credentials.
- `src/main.rs`, `src/search.rs`, `src/tab_manager.rs`: Module variant, tool registration, message routing, title/view/subscription and close routing integration.
- `src/mailbox_scanner/setup.rs`: secure password text_input pattern.
- Cargo.toml already provides reqwest, tokio, tokio-util, futures-util, hickory, thiserror. User approved roxmltree or quick-xml. Select roxmltree 0.20 for bounded read-only namespace-aware tree traversal, matching the existing transitive lockfile version. Parse locally then return owned application records; never hold borrowed nodes across async work. Its MIT license and ParsingOptions (allow_dtd, nodes_limit) were checked in version-specific upstream documentation. No dependency is added during planning.

## Target behavior

### Inputs and scope

One domain/email input, optional password and optional discovery username override (default email when available). Validate DNS/IDNA using existing hickory/reqwest URL facilities; preserve mailbox local-part case. Reject URLs, ports, IP literals, display-name syntax and malformed mailbox input. Support ordinary unquoted addr-spec only and explain unsupported forms. Domain-only input must not fabricate a mailbox; personalized requests are marked needs-email, while DNS and generic configuration retrieval still run. Expand known Autoconfig placeholders only when their input exists; retain unresolved templates explicitly.

Discovery collects all sources even when a client would stop early. Separate configuration provenance from endpoint work: identical endpoints share a TCP result, but every source declaration remains visible. Preserve document order, username templates, advertised TLS/authentication settings, SRV priority/weight, record owner/target, configuration URL and redirect history. Declared security is not verified by TCP success.

### Discovery matrix

1. SRV: `_submission._tcp`, `_submissions._tcp`, `_imap._tcp`, `_imaps._tcp`, `_pop3._tcp`, `_pop3s._tcp`, `_caldav._tcp`, `_caldavs._tcp`, `_carddav._tcp`, `_carddavs._tcp`, `_autodiscover._tcp`. Retain every answer; target `.` is explicit unavailability and never probed. Record CNAME evidence and reject loops. Query DAV TXT at corresponding service owner; parse each character-string as its own key/value attribute and preserve RR boundaries as specified below. Missing path uses well-known discovery. Do not label mail exchanger port 25 as SMTP account submission.
2. Thunderbird Autoconfig: HTTPS `autoconfig.<domain>/mail/config-v1.1.xml` and `<domain>/.well-known/autoconfig/mail/config-v1.1.xml`; include correctly URL-encoded emailaddress only when supplied. Query ISPDB by domain. Parse all incoming/outgoing alternatives and preserve every auth/socketType option and username template within each server, including unknown values. Never import or display server-provided password fields. Query MX as provider evidence only; Thunderbird's provider-domain fallback needs its public-suffix service, absent here. Mark MX-derived provider lookup unassessed; do not strip labels or add a PSL dependency. This does not block the core discovery sources.
3. Autodiscover: HTTPS `<domain>/autodiscover/autodiscover.xml`, `autodiscover.<domain>/autodiscover/autodiscover.xml`, and SRV-derived HTTPS authority/port. Use correctly escaped POST bodies and proper schema namespaces. Make separate Outlook POX and MobileSync requests with a real supplied mailbox; parse settings, application errors, redirectUrl, redirectAddr and MobileSync redirects. Retain IMAP/POP3/SMTP, advertised EWS URLs, and ActiveSync URLs. Exchange protocol host metadata without a corresponding supported endpoint remains visible as metadata, not an invented mail configuration. Domain-only requests requiring mailbox are skipped. A conventional `/Microsoft-Server-ActiveSync` URL alone is merely a guess, never proof of discovery.
4. DAV: HTTPS domain well-known CalDAV/CardDAV and SRV-target discovery using the advertised scheme (HTTP for _caldav/_carddav, HTTPS for _caldavs/_carddavs) and explicit port. Respect TXT path when provided; it must start with one slash and must not contain a scheme, authority, fragment, controls or invalid escapes. Keep SRV host/port fixed; never allow Url::join to reinterpret TXT as another origin. Invalid paths remain malformed evidence. No plaintext credentials. No PROPFIND/principal/calendar/address-book traversal. A path or redirect is discovery evidence; a 200 response alone is not proof of DAV support.
5. Explicitly labeled common-host guesses for mail services, finite list only: imap/mail, pop/pop3/mail, smtp/mail with relevant standard ports (143/993,110/995,587/465). Keep guesses separate from published configuration even if TCP connects. No arbitrary subdomain enumeration. Plain HTTP can be checked without credentials for legacy Autoconfig/Autodiscover redirect evidence; mark insecure evidence and never send a password there.

### Optional credentials and HTTP transport

Start unauthenticated. A missing password yields skipped-needs-password on challenged discovery requests, without aborting public discovery. Support HTTP Basic over verified HTTPS using existing reqwest; expose NTLM/Negotiate/OAuth-only challenges as unsupported authentication, even when a password exists. Do not add authentication crates or browser OAuth as an implicit scope extension.

Each supported credential-dependent check without a supplied password must remain visible as its own result row labeled **Skipped — password not supplied**, with check name and server URL/host/port. Do not hide it, leave it indefinitely checking, or collapse it into a generic credentials-required summary. Distinguish **Awaiting approval** when a password is available but transmission has not been approved, and **Unsupported authentication** for unsupported challenges. Supplying a password changes eligible rows to awaiting approval without sending anything; the explicit per-request approval remains mandatory. Preserve the prior skipped attempt in source history after a later approved retry. Include a deterministic UI fixture and assertion for the missing-password label and destination.

Use a masked transient password field; State privately owns the optional secret until Clear, new run, or close, including while public discovery is complete and approvals remain pending. Clear action removes it and disables approval until re-entered. Authenticated task receives only a short-lived copy, dropped on completion/cancellation. Never derive Debug on credential-bearing types or store secrets in reports, errors, snapshots, files or configuration. Keep secrets out of queued result messages. Do not claim guaranteed memory zeroization using ordinary Strings. Time awaiting human approval is not network time: public discovery has a 90-second deadline, and each approved retry gets a fresh 15-second deadline covering its request/body. New run clears pending approvals and requires a newly supplied secret.

Before a password is transmitted, show a Credentials required badge and a Send credentials… button in the discovery source row, analogous to the analyser's Show certificates button. Clicking it only opens a centered opaque overlay using certificate_overlay.rs as the visual reference. Show the exact HTTPS URL, hostname, effective port, username, challenge scheme and redirect/source history; the password stays masked. The overlay has Cancel and Approve and send buttons; opening/closing it, pressing Enter in the underlying form, or supplying a password never approves transmission. Approval is single-use, bound to the displayed request, origin, username and run ID. Newly redirected requests require fresh approval, including a different URL on the same origin. Duplicate queued approvals cannot send twice. Unsupported authentication remains visible with no enabled send action. This is part of the module's requested user flow, not an extra development approval checkpoint. Validate certificates normally, strip authorization on every redirect, reject URL userinfo, unsupported schemes and HTTPS downgrade. Follow public cross-origin discovery redirects without credentials, preserve the chain and bounded loop detection. No parent-domain Autodiscover fallback that could disclose credentials. Distinguish missing email, missing password, unsupported auth, bad credentials and TLS failure.

Use reqwest with no automatic redirects and no proxy (matching direct TCP semantics), strict certificate checks and explicit request construction. Per-request deadline 5s including body, max body 1 MiB enforced while reading regardless of Content-Length, max 5 HTTP/XML redirects combined per branch, 8 concurrent operations, max 256 candidates/256 addresses per run. Public discovery has a 90s deadline; each approved retry has a fresh 15s deadline; human waiting is excluded. Surface truncation/timeout explicitly. XML rules/limits are below; validate expected schema and parent context rather than matching any descendant named Server. Handle XML encodings explicitly; unsupported encodings are reported, not lossy-decoded silently.

Aggregate budgets: at most 128 public HTTP requests including redirects; 128 DNS requests including fixed SRV/TXT/MX lookups and max 5 CNAME follow-ups per branch; 32 explicitly approved credential requests per run, separately budgeted. Each credential-bearing request requires its own approval, including replay after a redirect. Public unauthenticated continuation after an approved retry has a bounded 5-request branch budget within the retry deadline. TCP work is capped by the 256-socket budget and shares the 8-operation concurrency ceiling. Follow-up admission is ordered by source/record/branch identity, not response completion order. Unscheduled work gets a visible budget-exhausted/incomplete marker. Do not retain unbounded response buffers while waiting for earlier sources.

### Reachability and precedence

DNS-SD correction: DAV TXT strings are separate key/value attributes, not concatenated fragments. Parse each character-string independently with case-insensitive keys and preserve each RR boundary. For repeated keys within one RR use the first occurrence per RFC 6763 and show duplicates as evidence; conflicting path RRs remain ambiguous rather than inventing a concatenated path. Admission order follows fixed source order above, then canonical RR target/port/priority/weight or XML document order; concurrency completion order must not decide retention. Enforce 20,000 XML nodes and maximum element depth 64; body/node bound limits parser allocation and depth is checked iteratively after parsing. Use allow_dtd:false; normal predefined entity references remain valid, external/entity declarations fail, and harmless empty DTD accepted by roxmltree is tolerated rather than introducing a homegrown XML lexer. Candidate/address limits produce explicit incomplete-results markers, count omitted records when known and record unknown counts as unknown.

401 with supported Basic challenge is needs-credentials; 401 with only NTLM/Negotiate/Bearer is unsupported-auth; 401 without usable challenge is malformed/unsupported challenge. After an approved attempt, 401 means credentials rejected by that request, while 403 is access denied with no asserted password diagnosis. A redirect always drops Authorization and sends no credentials further. One approved attempt per challenged request/run, separately for POX, MobileSync and DAV. A retry or changed username requires explicit new approval; no automatic loops.

Resolve advertised hostnames, display each A/AAAA socket and TCP outcome; deduplicate exact sockets, retain host names for evidence. TCP opens and closes within 3s without application bytes or TLS. Connected means only TCP reachable. Show partial-family failure rather than one misleading service success. Exclude disabled/unresolved/invalid targets and show why. Cancellation/run IDs prevent stale completions from populating later runs; close/tab removal cancels network work immediately and releases secrets.

Source rows show found/absent/disabled/failed/malformed/skipped/truncated independently of TCP results. Service sections display every declaration, including conflicting security/username/path metadata at the same host/port. Source precedence annotations reference rule/source and uncertainty; TCP success must not erase a higher-ranked failed source or automatically imply a client chose a fallback.

eM Client tags cover its documented public-source order only: SRV, Microsoft 365, guessed Autodiscover, guessed mail settings. Registry overrides and SCP/Active Directory are unassessed. Microsoft 365 detection is not inferred solely from MX; if a documented public mechanism is not implemented, show an unassessed stage. Never claim exact client selection when earlier stages/authentication are unassessed. Thunderbird tags require a verified source/version from the FOSS pass. Equal-priority SRV records form a weighted-choice group, not a deterministically chosen hostname; annotate unavailable weights and fallback tiers. No single global winner across clients or services.

FOSS comparison decisions: Thunderbird tags say “ISP-source preference (source snapshot 2026-12-01)”: HTTPS autoconfig host, HTTPS well-known, then allowed legacy HTTP variants. Actual preferences, local files and MX provider fallback are unassessed, so do not claim installed-client selection. RedirectAddr changes discovery mailbox only; keep original/overridden authentication username separate and show both identities in approval. Reconstruct POX/MobileSync POST bodies and Content-Type deliberately after protocol redirects; never rely on generic redirect replay converting POST to GET. Preserve unsupported/unknown protocol metadata and ambiguous advertised security without port-based claims of verified TLS. No NNTP/Graph/OWA scope expansion.

## Phases and files

1. Domain model/input/parser fixtures: `src/email_autoconfiguration.rs` and children `input.rs`, `report.rs`, `xml.rs`, `autoconfig.rs`, `autodiscover.rs`. Add approved direct roxmltree dependency in Cargo.toml/lock. Keep network-independent parsing tests. Add main module declaration for compilation.
2. Public discovery: children `discovery.rs`, `dns.rs`, `http.rs`, `dav.rs`; use crate::dns without changing analyser DNS behavior. Implement limits, provenance, redirects, source statuses and cancellation; local DNS/HTTP fixtures.
3. Credential retry and reachability: `credentials.rs`, `http.rs`, `discovery.rs`, `tcp.rs`, `report.rs`; consumed per-request approvals, transient credentials and socket-level deduplication. No mail protocol authentication.
4. Iced integration and precedence: root State/Message/view/subscription plus `selection.rs`, `credentials.rs`; main/search/tab_manager routing; narrowly expose analyser check_view helpers. Add fixture screenshots in new module and tab tests following existing iced_test patterns. Integrate cancellation for tab and window close: inspect close_window_from, explicitly cancel this module before final iced::exit, and cancel defensively in State::drop. Do not rely on CloseTab handling being used for window exit.

Execution: 1 -> 2 -> 3 -> 4. Each phase must compile independently and includes tests for its behavior. Reassess phase boundaries after critique so no unsupported mock UI or unreachable code is mistaken for a shipping feature.

## Validation

Mandatory after Rust edits: cargo fmt --check; cargo check --locked. Run focused cargo test filters per phase, then cargo test --locked and cargo clippy --locked --all-targets at integration. Do not use real credentials or rely on public network services in automated tests.

Fixtures: malformed/namespace-confused/DTD/deep/oversized XML; multiple incoming/outgoing alternatives; placeholder expansion with domain-only and email; POX and MobileSync errors/redirects; TXT split strings/path and SRV target dot/weights/priorities; CNAME loops; missing records vs SERVFAIL; HTTP redirect relative/cross-origin/downgrade/loops; credential headers and cancellation; username override; unsupported auth; all-source retention with deduped TCP; localhost IPv4/IPv6 listeners and failures; stale run messages; tab/window close and long report layout. Verify discovered vs guessed, advertised TLS vs TCP-only, and partial-family results visually.

## Out of scope

Registry and SCP/LDAP, exact installed-client emulation, mail logins or protocol diagnostics, OAuth/NTLM/Negotiate implementation, mail delivery/MX health/SPF/DKIM/DMARC, DAV resource enumeration, ActiveSync provisioning/sync, JMAP expansion absent explicit later scope, persistence, broad analyser refactoring and README changes.

## Sources to verify in comparison/review

- eM Client official FAQ, “How does Autodiscover work?” and override documentation: https://www.emclient.com/faq-getting-started
- RFC 6186: https://www.rfc-editor.org/rfc/rfc6186.html
- RFC 8314 (implicit TLS submissions update): https://www.rfc-editor.org/rfc/rfc8314.html
- RFC 6764 (DAV SRV/TXT/well-known): https://www.rfc-editor.org/rfc/rfc6764.html
- Mozilla format: https://wiki.mozilla.org/Thunderbird:Autoconfiguration:ConfigFileFormat
- Thunderbird source/ISPDB: https://github.com/thunderbird/autoconfig (fixtures/reference only, no copied GPL code); locate actual client discovery implementation for comparison.
- Microsoft POX errors: https://learn.microsoft.com/en-us/exchange/client-developer/exchange-web-services/handling-autodiscover-error-messages
- Microsoft MobileSync schema: https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-ascmd/45d24b78-559e-4aa9-8294-3e40261dda23

## Critique resolution log

- Exploration agent verified routing/reuse boundaries; retained independent connect-only TCP and strict HTTPS discovery. Corrected agent statement about XML absence: parsers exist transitively in lockfile; direct dependency approval still needed.
- Direction approved, including explicit credential overlay; XML alternatives approved, roxmltree selected. Round 1 fixed secret ownership, request-bound approvals, DNS-SD TXT attributes, deterministic truncation, HTTP auth classification and window-close cancellation. Round 2 reviewer: “The plan looks great.” FOSS comparison and domain expert critique next.
- FOSS pass: Thunderbird FetchConfig.sys.mjs lines 58–135/171–240, ExchangeAutoDiscover.sys.mjs lines 233–365/487–512, readFromXML.sys.mjs lines 115–147/229–345, AccountCreationUtils.sys.mjs lines 237–269 (master snapshot 2026-12-01). Incorporated per-server option retention, separate mailbox/auth identity, explicit POST reconstruction, qualified tags and deferred PSL-dependent MX fallback. No source code copied; Thunderbird source is MPL-2.0, comparison only.
- Expert pass: preserved DAV SRV HTTP/HTTPS semantics, constrained TXT path so it cannot change authority, added separate aggregate DNS/public HTTP/approved retry budgets. Reviewer found no other blockers. Keep approval as a consumed pending request, never a reusable origin-wide boolean.
- Final independent cross-reference audit passed: all master features map to phase steps, order/contracts align, workflow config/handoff agree. Standardized URL-userinfo rejection wording. No material gaps remain.

## TODO before dispatch

- [x] Direction approved and XML parser dependency explicitly approved (roxmltree or quick-xml).
- [x] Complete agent/FOSS/expert reviews and resolve every item.
- [x] Create self-contained phase docs, goon.yaml, initial handoff; audit cross-references (ordered 1 -> 2 -> 3 -> 4; final audit recorded below).
- [ ] Re-read AGENTS.md, Rust/iced guides; verify symbols and working-tree state.
- [x] Verify parser license/features/limits against selected version; no unapproved dependency. roxmltree 0.20 MIT, node limit and DTD option checked.
- [x] Run/document baseline quick checks; fmt/check --locked passed on 2026-12-01; no application code changed.
- [x] Recheck source/version evidence for selection annotations and Microsoft 365/MX fallback scope. Use source snapshot label, unassessed Microsoft 365 and PSL/MX inference.

## Appendix A: dispatch preamble

Read AGENTS.md, installed Rust/iced guides, this plan, assigned phase doc and latest handoff. Preserve single executable, existing architecture and scope. No unsafe, new languages, unapproved crates, registry access, README edits or unrelated refactors. Use module-qualified names, no mod.rs, no production unwrap. Run fmt/check and focused tests, clippy as appropriate. Never test with real passwords or expose secrets. Report files changed, behavior, exact checks/results and remaining limits. Commit only the assigned completed phase when authorized by execution workflow; no AI attribution. Stop and report real uncovered design decisions or required exceptions.

## Appendix B: resume

On /goon email-autoconfiguration read goon.yaml, latest handoff, AGENTS.md and installed Rust/iced guides, then MAP_PLAN.md and the next pending MAP_PHASE_N.md. Track progress locally as the user requested. No GitHub boards/issues/milestones are to be created. Before execution verify branch/tree and referenced symbols; baseline commit is 888bdb5, master. Do not treat pending phases as completed implementation.
