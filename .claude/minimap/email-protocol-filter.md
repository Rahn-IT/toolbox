# Minimap: Email discovery protocol filter

**Slug**: email-protocol-filter
**Created**: 2026-12-01

## Checklist

- [x] Phase 1 — Model protocol selection and source ownership
- [x] Phase 2 — Filter results and reveal hidden protocol evidence
- [x] Phase 3 — Validate filtering and compact presentation

## Goal

Add a Protocol dropdown to Email Autoconfiguration Check, defaulting to All. Per the user's clarification, this filters results only. Choosing a protocol reveals normally hidden results for that protocol without starting, changing, or repeating any discovery requests.

## Current state

`src/email_autoconfiguration.rs` owns input, run identity, progress, credentials, and approval state. `report.rs` has seven named Service variants plus Other(String), but Source has no explicit service association. `view.rs` groups by discovery method, hides absent sources and unusable/unprobed candidates, and keeps Nothing Found placeholders for empty sections. Autodiscover groups POX/MobileSync/redirect attempts by normalized endpoint. `discovery.rs` has protocol information when it creates SRV/TXT, DAV, and guessed-host sources; shared XML sources can advertise several protocols. `tcp.rs` records DNS resolution failures in Candidate.notes, without fabricating a socket Probe.

Existing dropdown style is in `src/analyse_connection.rs`: label, pick_list with padding [12,16], Fill width, field gap 6. Guides are available at C:/Users/Luca/.codex/guides and the iced/minimap skills.

## Target state

- Protocol dropdown, right-aligned above the results: All, SMTP, IMAP, POP3, CalDAV, CardDAV, ActiveSync, EWS, Other. TLS variants belong to their parent protocol. Other covers unknown advertised services, excluding Autodiscover's DNS bootstrap metadata.
- Selection is module UI state, independent of run identity. It can change during and after a run and persists when the top input changes. All is the initial default.
- All keeps the current compact display, headings, and empty-section rows.
- A specific selection filters candidates by Service and source rows by explicit protocol association. Shared XML discovery rows remain eligible; they are not themselves a selected-protocol configuration. Bootstrap Autodiscover SRV rows remain relevant as shared discovery dependencies. MobileSync attempts belong to ActiveSync because that schema only produces ActiveSync settings.
- Selected mode reveals retained absent source attempts (Not Found), missing-endpoint candidates (No Endpoint), and completed candidates with no socket probe (Not Checked, or an available concise DNS resolution failure). Unknown/malformed entries are never promoted to working configurations.
- Each existing Autodiscover hostname section stays grouped with one discovery row per endpoint in both modes. Selected mode exposes matching candidates and a grouped Not Found result; do not restore separate POX/MobileSync/redirect request rows.
- An empty relevant section still has one Nothing Found row. Use fixed relevance rules independent of incremental source arrival: DAV TXT and DAV for CalDAV/CardDAV, Common hostnames for SMTP/IMAP/POP3, shared XML and SRV/bootstrap discovery for all selections. Do not manufacture a selected-service candidate from a shared XML document that did not advertise it.
- A successfully parsed shared document with no candidate matching the selected protocol shows a neutral No Matching Configuration status. This is a document discovery row, not an invented candidate. Pending/approval/missing-password/error statuses retain precedence.
- Selecting a protocol never schedules deferred HTTP fallback or invents a failed HTTP attempt when HTTPS prevented that attempt. Reveal only retained actual attempts; keep existing HTTPS-first omission of deferred fallback.
- Keep current transport badges, SRV owner labels, host/port tags, reachability tags, domain-approval buttons, padding, and compact rows. No tooltips or explanatory prose.

## Constraints

- User clarification: Filter results only. No request filtering or new network work on selection.
- `AGENTS.md` §§2–8,11–13: Rust/iced, no unsafe/new crates, preserve single executable and existing architecture, scoped changes, standard validation, no README/AGENTS edits.
- `C:/Users/Luca/.codex/skills/iced/SKILL.md`: TEA state/message changes, owned data in state, view derives widgets, match current pick_list styling.
- `C:/Users/Luca/.codex/guides/RUST_STYLE.md`: straightforward modules and explicit domain data, no speculative abstraction.
- Conversation requirements: preserve independent DNS spinners, shared DNS worker, credential domain boundaries and one-click approval, HTTPS-first fallback, and minimal UI text.
- `C:/Users/Luca/.codex/skills/minimap/SKILL.md`: one plan, one constructive critique round, user checkpoint before execution. Phases are scoped as one commit each.

## Out of scope

Network request selection, rediscovery on dropdown changes, protocol handshakes, new discovery methods, credential changes, DNS worker changes, multi-select UI, persistence across application restarts, and broader view redesign. Deferred HTTP attempts remain omitted because no attempt was made.

## Phases

### Phase 1 — Model protocol selection and source ownership

**Goal**: State represents the selected protocol, and even failed sources retain enough metadata to match it accurately.
**Files**: `src/email_autoconfiguration.rs`, `src/email_autoconfiguration/protocol.rs` (if a small sibling enum is warranted), `src/email_autoconfiguration/report.rs`, `src/email_autoconfiguration/discovery.rs`, existing fixtures in `screenshot.rs`, `tests.rs`, `view.rs` and other constructors found by rg.
**Steps**:
1. Add a small selection enum with All default, dropdown options, Display, and explicit Service matching. Group secure/plain protocol variants together; distinguish Other configuration from Autodiscover bootstrap metadata.
2. Add a State selection field and Message handler that changes only the presentation selection. Do not clear the report, alter run ID, reset approvals, or start a Task.
3. Give Source an optional service association: Some for protocol-specific SRV/TXT/DAV/guess checks and ActiveSync for MobileSync, None for shared XML/bootstrap checks. Populate in dns_result, push_job, guesses, and the separately constructed retry source from existing typed specifications/Kind values, rather than parsing a redirected hostname or display text. Preserve this association in authenticated retries.
4. Update initial-report and screenshot/test constructors without changing query generation, IDs, budgets, or retained data.
**Exit criteria**: Existing discovery behavior compiles unchanged; tests verify All default, service matching, source ownership (including empty DAV and bootstrap), and selection changes preserve active run/report/credentials.

### Phase 2 — Filter results and reveal hidden protocol evidence

**Goal**: The dropdown filters a live/completed report, and selected mode exposes relevant absent, invalid, and unprobed entries.
**Files**: `src/email_autoconfiguration/view.rs`, `src/email_autoconfiguration.rs`, `src/email_autoconfiguration/protocol.rs` if created.
**Steps**:
1. Add the Protocol pick_list right-aligned above the results, using the connection analyser input padding. Keep it enabled while discovery runs because it changes presentation only.
2. Apply service/source relevance before rendering rows, with All retaining the existing compact hide rules.
3. For selected mode, render retained absent attempts and missing-endpoint/unprobed candidates with accurate concise statuses. Never show No Connection without an actual failed socket probe.
4. Keep Autodiscover grouping by endpoint, one discovery row per endpoint, and approval buttons. Reveal matching hidden candidates and grouped absence without separate POX/MobileSync/redirect rows. Preserve empty relevant headings using fixed method relevance rules, and suppress irrelevant method sections.
5. Show a neutral No Matching Configuration status when a successfully parsed shared document has no matching candidate. Preserve pending, approval, missing-password and error status precedence; do not create a service candidate merely to represent absence.
6. Preserve deferred HTTP omission; selection cannot make HTTP run or turn an unscheduled branch into Not Found.
**Exit criteria**: All looks unchanged apart from the dropdown; selecting IMAP shows both IMAP/IMAPS and hidden IMAP evidence, excludes other configurations, and switching back restores All immediately without network work.

### Phase 3 — Validate filtering and compact presentation

**Goal**: Filtering behaves consistently for live updates, empty checks, redirects, mixed XML and credential retries.
**Files**: `src/email_autoconfiguration/tests.rs`, `src/email_autoconfiguration/view.rs` tests, `src/email_autoconfiguration/discovery.rs` tests where source metadata is created, `src/email_autoconfiguration/screenshot.rs`, `src/tab_manager/tests/screenshots.rs`, relevant screenshot artifacts, this plan.
**Steps**:
1. Extend meaningful existing tests for All hide behavior and add selected-mode cases covering absent SRV/TXT, empty/failed DAV after redirect, missing endpoints, no probes/DNS failures, mixed XML, shared-source absence, Autodiscover grouping, Other/bootstrap distinction, and no fabricated fallback results.
2. Verify changing selection during a run preserves incremental updates, stale-result rejection, cancellation, approved domains, and pending authentication; approval retries retain source scope.
3. Generate and visually inspect a focused selected-protocol screenshot for dropdown styling, labels, tags, and row wrapping. Keep screenshot generation isolated from README.
4. Run cargo fmt --check, cargo check --locked, relevant tests, full cargo test --locked, and cargo clippy --locked --all-targets. Record actual results and mark phases complete only after implementation/review.
**Exit criteria**: Relevant and full tests pass, formatting/compilation pass, lint findings are accounted for, and selected/All views have been visually checked.

## Critique log

Round 1 — 2026-12-01: Reviewer checked the actual state/view/discovery implementation and found the plan suitable for minimap. Addressed all three findings: (1) preserve one Autodiscover discovery row per endpoint instead of reintroducing per-schema rows; (2) define neutral No Matching Configuration for successful shared documents lacking the selected service, with credential/error status precedence; (3) use fixed method relevance rules so incremental progress does not cause irrelevant headings to appear. Also explicitly associate MobileSync sources with ActiveSync. Reviewer confirmed source metadata should be populated in dns_result, push_job, guesses, and retry; existing deferred HTTP omission needs no queue/status redesign.

Approved by user, with placement refined to right-aligned above results. Execute the phases directly with available tools and focused agent assistance; the separate dispatch-loop skill is not installed. No additional execution checkpoint is needed after the user's approval.

Phase 1 implemented and committed as bb9665c: source metadata, selection state and matching; 58 email discovery tests passed, 1 ignored. Formatting and compilation passed.

Phase 2 code review corrected two edge cases: admit actual matching candidates even if a MobileSync request unexpectedly receives another schema, and preserve relevant terminal errors ahead of neutral grouped No Matching Configuration without reviving consumed historical password challenges. Dropdown is right-aligned above results and remains presentation-only during a run.

Phase 2 committed as 4604eeb. Phase 3 added seven behavioral tests and a dedicated selected-IMAP screenshot fixture, covering retained hidden evidence, All round-trip, mixed-schema responses, grouped error/credential precedence, redirected DAV scope, Other/bootstrap distinction, and zero tasks on selection. User's followup also simplified the input placeholder to alice@example.com.

Validation completed: cargo fmt --check and cargo check --locked passed; full cargo test --locked passed with 331 passed and 13 ignored; isolated screenshot generation passed and All/selected views were visually inspected. cargo clippy --locked --all-targets completed with warnings and no errors. No release build or publication was performed.
