# Phase 4: iced module, credential overlay and precedence

Prerequisites: phases 1–3 compile with tested parser/discovery/approval/TCP backend. Read AGENTS.md, installed iced/Rust guides, MAP_PLAN.md and handoff. Goal: searchable module matches analyser layout, shows all evidence and requires a separate approval before sending credentials.

## File changes

- `src/email_autoconfiguration.rs`: State, Message, new/update/view/subscription, cancellation and Drop.
- `src/email_autoconfiguration/credentials.rs`: overlay view and private view state, using backend approval types from phase 3.
- Add `selection.rs`, `screenshot.rs` (cfg(test)); add module tests as needed.
- `src/main.rs`: Module variant alongside AnalyseConnection.
- `src/search.rs`: Tool registration and keywords email/autoconfig/autodiscover/SRV/SMTP/IMAP/POP3/CalDAV/CardDAV/ActiveSync.
- `src/tab_manager.rs`: import, TabMessage, update/title/view, selected-tab subscription and close/window cancellation.
- `src/analyse_connection.rs`, `src/analyse_connection/check_view.rs`: narrowly expose check_view and only reused helpers at pub(crate); no restyling/refactor of analyser.
- `src/tab_manager/tests/screenshots.rs`: dedicated new-module screenshot test using existing render_screens. Leave existing README screenshot generation and README unchanged.

## Implementation steps

1. Match the actual existing lifecycle:

```rust
impl State {
    pub const TITLE: &'static str = "Email Autoconfiguration";
    pub fn new() -> crate::OpenedModule;
    pub fn update(&mut self, message: Message) -> iced::Task<Message>;
    pub fn view(&self) -> iced::Element<'_, Message>;
    pub fn subscription(&self) -> iced::Subscription<Message>;
    pub fn cancel(&mut self);
}
```

These are signatures for implemented methods, not a literal Rust impl with missing bodies. `new` returns `(crate::Module::EmailAutoconfiguration(state), focus_task)` like analyser; backend results carry run ID when mapped into Message. Before: no registered tool. After: main Module and tab routes handle State with no changes to unrelated modules.

2. State owns input, username override, masked optional secret, current run ID, report, consumed/pending request map, overlay selection and cancellation token. New run cancels old work, clears old approvals, increments ID and uses a newly supplied secret (do not accidentally erase the newly entered password when resetting old run). Late completions are ignored. Clear password is available after discovery; results remain visible, sends disabled until password supplied. Editing discovery input clears prior run results/approvals; username edits invalidate auth approvals but can preserve public evidence. No global secret state.
3. Form matches analyser: max width 680, 16px spacing, rounded inputs padding [12,16], 24px outer padding. Domain/email and optional password/username, Discover and Cancel/Clear actions. Results scroll; group by service and source with analyst-friendly check rows. Display published configuration vs guess, source URL/record, all declared host/port/path/security/auth/usernames, priority/weight, alternate/overridden tiers, TCP sockets and per-family outcomes. Source attempts remain visible when nothing is discovered. Explicit skipped/unsupported/incomplete reasons avoid a misleading blank or success badge.
4. Credential button flow: Credentials required badge plus Send credentials… on the challenged row. It opens only an opaque centered dim-backdrop panel modeled on `analyse_connection/certificate_overlay.rs` (max width 760/max height 540, scrollable content). Show normalized and human-readable destination host, effective port, full URL, method/schema, original and redirected mailbox, login username, auth scheme and source/redirect chain. Never reveal password or sensitive server fields. Buttons Cancel and Approve and send; with no password, masked input can collect it before approval. Unsupported/plain HTTP challenge has no enabled approve action. Main-form Enter is disabled while overlay open; Escape cancels, focus stays in panel, Enter alone never implicitly approves. Opening/closing and password typing send nothing.
5. Approval handler consumes the phase-3 pending request and validates displayed run/request/username/URL before producing task. Close overlay and mark request busy before returning task. Duplicate/stale messages do nothing. Every redirected authenticated request needs fresh display/approval; no “trust server forever” switch.
6. Reuse check_view badges/table with narrow visibility changes. Do not couple to analyser HTTP/port probe state. Add a tiny neutral explanation that TCP connected does not validate TLS/authentication; keep source status separate from socket status.
7. selection.rs: deterministic evidence annotations, not actual installed-client simulation. eM Client documented public-source order SRV -> Microsoft 365 -> guessed Autodiscover -> guessed mail; registry/SCP/Microsoft 365-specific checks are unassessed. Thunderbird ISP-source preference from snapshot 2026-12-01: HTTPS autoconfig host -> HTTPS well-known -> allowed HTTP alternatives; local overrides/preferences/MX fallback unassessed. Show rule and limitations, never “chosen” when an earlier unassessed stage could change it. SRV equal-priority weighted candidates remain a group. Do not sort by TCP success or suppress any alternative.
8. CloseTab calls state.cancel then Action::Close; State::drop also cancels. Before final `iced::exit()` in `TabManager::close_window_from`, iterate all email module states and cancel, including if mailbox close took several steps. Preserve mailbox closing/cancellation flow. Application shutdown must not rely on CloseTab or Drop executing before process exit. Switching tabs need not cancel public discovery; subscriptions are selected-tab-only and the secret is not displayed on other tabs.

## Spot checks

Every supported check skipped for lack of a password stays visible individually with the exact label **Skipped — password not supplied**, check name and destination URL/host/port. This is separate from **Awaiting approval** (password present) and **Unsupported authentication**. Entering a password may enable approval but sends nothing; preserve earlier skipped attempts in source history after retry. Add a missing-password screenshot fixture and assert the check name, destination and label remain visible, including after public discovery completes.

| UI/action | Expected |
|---|---|
| Domain-only scan | public sources; personalized sources visibly need email |
| Supported challenge, no password | visible check/server row: Skipped — password not supplied |
| Password supplied, no approval | Awaiting approval; no authenticated request |
| Challenge row with optional password | button opens overlay, zero auth requests |
| Approve and send | one request to exactly displayed destination |
| Cancel/Escape/main Enter | no approval/transmission |
| New run while old completion queued | old result ignored |
| Four contradictory configurations | all four visible with evidence/tags |
| Shared host/port, different TLS/login | declarations stay separate |
| Close tab/window while request pending | cancelled, secret released |
| Narrow window/long URL/many records | scrollable readable panel, buttons accessible |

## Verification and completion

Run `cargo fmt --check`, `cargo check --locked`, `cargo test --locked email_autoconfiguration`, `cargo test --locked`, `cargo clippy --locked --all-targets`. Do not add -D warnings solely to turn existing unrelated warnings into scope. Add isolated ignored `generate_email_autoconfiguration_screenshots`; run that exact filter with --ignored and inspect images using view_image. Fixtures: full multi-source report, domain-only skips, credential overlay, unsupported auth, incomplete budget and IPv4/IPv6 split. Dummy secrets only; screenshots contain no password text. Add interaction tests for overlay guard/duplicate approval and tab/window cancellation; tests must verify behavior rather than mirror match arms.

Exit: searchable runnable tool, all source evidence retained within explicit limits, no credential transfer without request-specific approval, TCP-only outcome wording, qualified client tags, complete close cancellation. Record exact checks and limitations in next handoff. README, registry, installed-client settings, dependency additions beyond approved XML, authentication protocols and unrelated architecture remain untouched.
