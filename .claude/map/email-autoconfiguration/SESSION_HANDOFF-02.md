# Email autoconfiguration: implementation handoff

2026-12-01. All four MAP phases implemented. User approved execution after reviewing the plan and explicitly requested visible missing-password skips and a separate credential approval button. User offered to help with manual testing. No unrelated changes existed before this work; no commits/pushes/releases were made. Working tree contains this implementation, MAP docs and three new screenshots.

## What works

Search for Email Autoconfiguration (email/autoconfig/autodiscover/SRV/SMTP/IMAP/POP3/CalDAV/CardDAV/ActiveSync keywords). Enter domain or email. All bounded discovery sources remain visible, including absent/disabled/error/skipped results and published alternatives/guesses. SMTP submission, IMAP, POP3, DAV SRV/TXT/well-known, Autoconfig/ISPDB, POX/MobileSync, advertised ActiveSync/EWS and MX evidence are included. Client annotations are explicitly qualified source preferences. TCP opens/closes only, with per-address IPv4/IPv6 results and shared-socket reuse.

Protected supported checks show **Skipped — password not supplied** without a password, or **Awaiting approval** with one. Send credentials… opens an opaque certificate-style overlay showing destination, port, URL, method, username and original/redirected mailbox. Opening/typing/cancelling does not send. Approve and send consumes exactly one matching pending request; duplicate/stale approvals are ignored. Redirects drop Authorization and new challenges require fresh approval. Tab/window close cancels work and clears State's secret. HTTP Basic over verified HTTPS only; unsupported auth is visible.

## Implementation map

- src/email_autoconfiguration.rs: State/Message/task lifecycle, run/request identity, pending approvals, secret ownership/cancellation.
- Children input/report/xml/autoconfig/autodiscover: validated input, owned evidence, bounded UTF-8 XML and namespaces, all alternatives/options, request bodies.
- Children dns/dav/discovery: configured resolver SRV/TXT/MX/CNAME, HTTP sources and redirects, separate approved retries, budgets/deadlines/provenance.
- http.rs: strict single-hop reqwest, no proxy/redirect/retry/ambient auth, body/deadline limits, typed errors, consumed HTTPS approval.
- tcp.rs: connect/close, socket/host association, retained probe reuse across retries.
- credentials/view/selection: masked secret/overlay, compact method-based result tables, qualified source annotations in evidence tooltips.
- screenshot/tests: deterministic fixtures, UI approval/skip checks and local-network tests.
- main/search/tab_manager: module registration, selected-tab subscriptions, explicit tab/window shutdown cancellation.
- analyser: only check_view and three shared badge helpers widened to crate visibility.
- Cargo.toml/lock: approved direct roxmltree 0.20; no version upgrades or other dependency additions.

## Validation actually performed

- cargo fmt --check: passed.
- cargo check --locked: passed, no compiler warnings.
- cargo test --locked: **303 passed, 0 failed, 13 ignored** (316 total). Baseline was 259 passed/12 ignored. Tests include parser namespaces/encoding/limits, source ordering, TXT safety, redirects/POST reconstruction, strict local TLS, no auth replay, missing-password UI, exact request approval, TCP zero payload/deduplication and tab/window cancellation.
- cargo clippy --locked --all-targets: passed with 35 binary / 37 test warnings, primarily existing style/enum-size warnings plus the new module's new()->OpenedModule convention matching the analyser. No clippy errors.
- cargo test --locked generate_email_autoconfiguration_screenshots -- --ignored: passed. Three screenshots generated and visually inspected. Regenerated after centering the form to match the analyser. README and its screenshot generator were untouched.
- git diff --check: passed (Git prints line-ending conversion notices).
- Release build: `$env:RUSTFLAGS = '-C target-feature=+crt-static'; cargo build --release --locked` passed. Final executable `D:/toolbox/target/release/toolbox.exe`, 26,357,760 bytes at verification. Required resources compiled/embedded; no installer or sidecar introduced.

One PowerShell invocation redirecting native clippy stderr to a log returned shell exit 1 despite a successful Finished line; reran normal cargo clippy and verified exit 0. Do not mistake that shell-redirection artifact for an outstanding lint error.

## Review fixes incorporated

Ordered HTTP concurrency preserves all source attempts even at timeout. Published configurations enter the cap before guesses. SRV invalid targets/port zero retain evidence without HTTP follow-ups. DNS CNAME hops bounded globally per branch. Missing password history survives approved retry. POX Action is case-insensitive. Returned IP-valued endpoints are supported without allowing IPs as discovery domains. Basic usernames containing ':'/controls rejected. A consumed password is not silently carried into a new run. Raw XML is not discarded merely because its authentication description happens to contain the password text; server password fields are ignored and returned textual evidence is redacted. No live credentials used in tests.

## Remaining live manual validation

User should open target/release/toolbox.exe, search Email Autoconfiguration, run a domain/email they manage without a password and compare all expected SRV/XML/DAV results. On a server requiring supported Basic discovery, confirm exact missing-password row/server. Open Send credentials…, cancel once, then approve only after verifying destination; check new results while earlier attempts remain. Close tab during discovery to check normal UX. These real-provider checks are not yet performed; do not claim installed-client or live-server parity.

Intentional limits remain: UTF-8 XML only, Basic-only credential discovery, no OAuth/NTLM/Negotiate, registry/SCP/LDAP, Microsoft 365-specific account probe, PSL-dependent MX provider fallback, protocol login or sync. Client tags are source preference estimates, not actual installed-client selections. Budgets/timeouts are visible, so unusually large configurations can be marked incomplete.

## Resume

Follow-up UI revisions requested by the user: title is now Email Autoconfiguration Check; Admin Required search text uses the theme's high-contrast text color. Removed standalone explanatory prose and Clear password button. Username/password fields render only when the domain/email input is nonempty. An empty username override displays the current entered email as the actual field value and updates with it; custom overrides persist, and clearing the override restores the default. Domain-only input leaves the default username empty. The same displayed username is used for approval/authentication. Follow-up fmt/check and 43 focused tests passed (1 screenshot test ignored); regenerated the three isolated screenshots. Earlier release-build/full-suite results above predate these UI follow-ups; cargo run --release rebuilds them.

All phase statuses complete. Read AGENTS.md, this handoff, MAP_PLAN.md and relevant source before addressing manual feedback. Keep scope tight. No further broad cleanup or repeated full checks unless a new code change/failure warrants them. Preserve local tracking and single executable model. Do not modify README or AGENTS.md without explicit approval.

Latest UI feedback: replace service-grouped cards and repeated source text with discovery-method headings (DNS SRV/TXT, Autoconfig XML, ISPDB, Autodiscover XML, DAV, common hostnames, MX). view.rs now reuses the connection analyser's exact check_view::table helper, widened to pub(crate). Rows show endpoint, essential transport/username/priority-weight and aggregate TCP status; full source/error/redirect/client-preference/per-IP evidence is on hover. Missing-password label and Send credentials button stay directly visible. Configuration alternatives are still separate rows. Focused 43 tests passed, including adjusted named-source skip assertion; screenshots regenerated and inspected. No backend/network behavior changed.
