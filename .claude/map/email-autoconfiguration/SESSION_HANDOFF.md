# Email autoconfiguration: initial planning handoff

## Project and scope

Toolbox is a single Rust iced desktop executable. Build a new Email Autoconfiguration module styled and composed like Analyse Connection Problems. Accept a domain/email, discover all SMTP submission/IMAP/POP3/CalDAV/CardDAV configurations through DNS SRV/TXT, Thunderbird Autoconfig/ISPDB, Autodiscover XML and DAV well-known discovery. Retain all alternate/overridden sources and labeled common-host guesses. Include advertised ActiveSync and EWS. Only TCP connect-and-close verifies service reachability; no mail login or synchronization.

Password optional; no password means protected discovery is visibly skipped. The user specifically requires a further approve button press before sending credentials, using the analyser Show certificates button/overlay style. Show exact destination URL/hostname/port, method/schema, username and source/redirect chain; opening overlay sends nothing. Approve once per request; every redirected credential request needs another approval. Support existing reqwest Basic over verified HTTPS only; unsupported OAuth/NTLM/Negotiate is explicit.

## Where things stand

2026-12-01, branch master, baseline commit 888bdb5. Initial working tree was clean; no unrelated changes needed committing. 98 source files at exploration. Application source/Cargo files remain unchanged; only this MAP directory was created. No implementation tests were added and no implementation exists yet.

Required airstrike Rust/iced guides/skills are installed at C:/Users/Luca/.codex. The site itself could not be fetched in this environment, but local capability checks found the guides/skills available, so no installation was necessary.

Direction approved. User authorized either roxmltree or quick-xml; plan selects direct roxmltree 0.20 (already transitive) for small bounded read-only XML trees. Checked version-specific ParsingOptions and MIT license. Standard reviewer approved after two rounds. Thunderbird source comparison completed; expert review completed and all three corrections incorporated. Cross-reference audit complete; phase dependencies are 1 -> 2 -> 3 -> 4. No known unresolved design blocker.

## Tracking and plan

User chose local tracking. Do not create GitHub boards/issues/milestones or push anything as part of this MAP. Remote Rahn-IT/toolbox; default branch master. Existing release workflow builds static-CRT Windows executable on version tags. Preserve single executable distribution, no installer/resources sidecars.

Read MAP_PLAN.md for complete decisions and review log. Phases:

1. MAP_PHASE_1.md — validated inputs, owned evidence and XML parsers: pending.
2. MAP_PHASE_2.md — bounded public DNS/HTTP/Autoconfig/Autodiscover/DAV discovery: pending.
3. MAP_PHASE_3.md — consumed request approvals and connect-only TCP: pending.
4. MAP_PHASE_4.md — iced module, overlay, tab/search integration and client annotations: pending.

Next: implement phase 1 after resume. Recheck git status, guides and referenced symbols first. Add approved direct XML dependency, pure parsers/model and main module declaration only; UI routes come later. Each phase must compile independently and use its verification checklist. Update this local handoff on completion with actual symbols/checks.

## Settled decisions and limits

- Latest user clarification: every supported check skipped without a password must show its own result row labeled **Skipped — password not supplied**, retaining check name and destination. Distinguish **Awaiting approval** and **Unsupported authentication**. Adding a password never sends it; explicit approval still required. Preserve skipped-attempt history and add a missing-password UI fixture/assertion in phase 4.

- All evidence remains visible within explicit reported limits. Deduplicate socket work, never source declarations. Source order is deterministic, not whichever request finishes first.
- Preserve optional auth/socket variants inside each server, unknown metadata and unresolved templates. Never import server-supplied passwords.
- Domain-only input does not invent an email address. RedirectAddr changes discovery mailbox, not authentication username.
- DAV SRV decides HTTP/HTTPS and port; TXT path cannot change authority. DNS-SD TXT strings are separate attributes; first repeated key wins with evidence.
- 8 concurrent operations, 5s HTTP incl body, 1 MiB body, 20,000 XML nodes/depth 64, 5 redirects/branch, 128 DNS and 128 public HTTP requests, public deadline 90s. Separate 32 approved credential requests, 15s approved branch, 5 public continuations. 256 retained candidates/256 sockets; limit/time omission visible.
- State privately owns secret while approvals are pending; Clear/new run/close drops it. Task copies are short-lived. No Debug/report/log/screenshot secret exposure; no memory-zeroization promise.
- eM Client tags cover documented public precedence, with registry/SCP/Microsoft 365-specific stages unassessed. Thunderbird tags only ISP-source preference from source snapshot 2026-12-01; local settings and PSL-based MX provider fallback unassessed. MX records remain visible. No exact installed-client prediction.
- No registry, LDAP/SCP, OAuth flow, NTLM, mail auth, DAV traversal, delivery diagnostics, new language, database, README edits or broad refactoring.

## Key files to read first

1. AGENTS.md — mandatory rules; Rust/default stack/single executable.
2. Installed Rust style and iced skill (goon.yaml paths) — opaque validated types, TEA composition.
3. MAP_PLAN.md + assigned phase doc — reviewed scope and contracts.
4. src/analyse_connection.rs — State/Message/new/update/subscription/view pattern.
5. src/analyse_connection/check_view.rs — table/badge helpers, currently private.
6. src/analyse_connection/certificate_overlay.rs — exact overlay visual pattern.
7. src/dns.rs — configured resolver/record queries and system address lookup.
8. src/analyse_connection/port_connectivity.rs — reference connect error mapping only; full probe exceeds scope.
9. src/main.rs, src/search.rs, src/tab_manager.rs — registration/routing/close paths.
10. src/tab_manager/tests/screenshots.rs — existing isolated screenshot rendering helper.

No project CLAUDE.md/style/workflow files were found; use AGENTS.md and installed guides. Existing modules sometimes use legacy patterns; do not refactor them just to align guides.

## Validation and run commands

Executed during planning: `cargo fmt --check` passed; `cargo check --locked` passed (4.83s). No code changed, so full tests/clippy were not run for this documentation-only MAP. No test counts or full-suite pass claims.

Implementation checks: cargo fmt --check; cargo check --locked; cargo test --locked email_autoconfiguration; integration cargo test --locked; cargo clippy --locked --all-targets. Run GUI via cargo run --locked when needed. New isolated ignored screenshot test must be added during phase 4; do not run the broad README screenshot generator. Tests use local fixtures and fake credentials, never public services or real passwords.

Known limitations: strict UTF-8 XML only, Basic-only auth, no Microsoft 365-specific account probe, no PSL-dependent MX fallback or registry/SCP discovery. These are explicit plan choices, not undiscovered parity promises. Whole analyser HTTP inspection cannot be reused because it permits invalid certificates; its TCP workflow also probes protocols. Window shutdown currently visits only mailbox scanner before iced::exit, so explicit email cancellation must be added there as well as tab close/Drop.

## End-of-session checklist

Run relevant fmt/check/tests/clippy; inspect scope and secret handling; record actual results/limitations; update phase statuses and write the next local handoff. Do not push/tag/release automatically. Commit only authorized implementation work; no AI attribution. The user asked that pre-existing unrelated changes be committed first if they exist; the planning baseline was clean.

The generated goon.yaml and this handoff are ready for user review. Any final additions can be incorporated without reopening settled direction or dependency approvals.
