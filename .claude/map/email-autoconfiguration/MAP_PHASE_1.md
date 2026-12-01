# Phase 1: inputs, evidence model and XML parsing

Prerequisites: read AGENTS.md, installed Rust/iced guides, MAP_PLAN.md and handoff. User approved roxmltree or quick-xml; use roxmltree 0.20, already in lockfile transitively. No other dependency approval exists.

Goal: compile independently with pure input/configuration parsing and owned evidence records. No UI registration or network requests yet.

## Changes

1. Cargo.toml: add `roxmltree = "0.20"` under dependencies. Refresh Cargo.lock using Cargo, inspect the diff; do not upgrade unrelated crates. First check after changing dependencies may run without --locked to update package dependency metadata, then all checks use --locked.
2. src/main.rs: add `pub mod email_autoconfiguration;` beside analyse_connection. Root `src/email_autoconfiguration.rs` initially declares child modules; State/Module routing comes in phase 4. Do not invent a temporary UI.
3. Add `input.rs`: private validated fields and `Target::parse(&str) -> Result<Target, Error>` (typed thiserror errors), with domain/mailbox accessors. Use existing URL/hickory validation to normalize IDNA/DNS, preserve local-part case, trim outer whitespace, normalize final DNS dot, enforce DNS length/label rules. Reject display names, quoted mailbox syntax, URLs/ports/IPs, empty labels and multiple @. Do not fabricate a mailbox for domain-only input. Username override is independent from discovery mailbox.
4. Add `report.rs`: primary Report with related records: stable source/request/candidate IDs, service, source kind/order, evidence status, advertised host/port/URL and vectors of socket/auth options, username templates, DNS records/priority/weight, redirect steps, partial/incomplete markers and optional socket outcomes. Distinguish published configuration, discovery URL, guess and metadata. No secret fields or raw unfiltered XML. Dedup keys must not erase source declarations. Names stay module-qualified; avoid separate traits for this fixed set of sources.
5. Add `xml.rs` shared parser boundary and `autoconfig.rs`, `autodiscover.rs` for schema-specific interpretation. Concrete parser interfaces should be:

```rust
// autoconfig.rs
pub(super) fn parse(xml: &str, target: &super::input::Target)
    -> Result<Vec<super::report::Candidate>, Error>;
// autodiscover.rs: settings, redirect and service error are distinct outcomes.
pub(super) fn parse(xml: &str) -> Result<Response, Error>;
```

Before: no parser boundary exists. After: these pure functions return owned records and cannot issue HTTP requests or carry borrowed XML nodes into async tasks. Candidate constructors must validate hostname/port/URL; invalid individual declarations remain evidence while valid sibling declarations survive.

The common parsing call uses the actual version's API:

```rust
let document = roxmltree::Document::parse_with_options(
    xml,
    roxmltree::ParsingOptions { allow_dtd: false, nodes_limit: 20_000 },
)?;
```

Transport enforces 1 MiB before this call; parser boundary also checks input length for direct callers. Check maximum element depth 64 iteratively. Tolerate harmless empty DTD as roxmltree does, never enable DTD/entity declarations or external resolution. Normal `&amp;`/XML predefined entities are valid. Input is strict UTF-8 (optional UTF-8 BOM); non-UTF-8 BOM/declarations return unsupported encoding. No lossy decoding, UTF-16 support or extra encoding dependency in this scope.

6. Autoconfig: validate clientConfig/emailProvider context, preserve every incoming/outgoing entry and every socketType/authentication option in source order. Expand known placeholders only if inputs exist; unknown placeholders remain visible unresolved templates. Ignore password fields entirely. Keep unsupported protocol/auth/security values as metadata, never silently default them to supported values.
7. Autodiscover: explicitly recognize Microsoft response root and POX response namespace (`.../outlook/responseschema/2006a`) or MobileSync response namespace (`.../mobilesync/responseschema/2006`). Prefix spelling is irrelevant; namespace URI/context matters. Parse settings/errors/redirectAddr/redirectUrl and MobileSync Server Type/Url/Name, retaining IMAP/POP3/SMTP, MobileSync and EWS URLs including internal/external evidence. `ASUrl` is EWS availability metadata, not ActiveSync. Unknown extensions remain bounded metadata, not invented services. Recognize advertised DAV extensions only with a documented fixture/schema mapping; otherwise retain unknown metadata and rely on DAV SRV/well-known discovery.
8. Provide escaped UTF-8 POX/MobileSync request body builders taking a real mailbox. Keep the requested schema and redirect mailbox in request metadata; never change authentication username on redirectAddr. Handwrite only the small standard five-character XML text escaping helper, not an XML parser.

## Spot checks

| Input/fixture | Expected |
|---|---|
| `Alice@Example.COM` | domain example.com, mailbox local-part Alice |
| `example.com` and `%EMAILADDRESS%` | unresolved template, no invented mailbox |
| Two IMAP entries, two auth options each | both declarations and all four options retained |
| POX redirectAddr | redirect outcome, no settings fabricated |
| MobileSync Server/Url | ActiveSync URL candidate |
| Wrong namespace, malformed XML | typed parse/schema error |
| Server password field | never reaches Report |
| Node/body limit or depth 65 | explicit limited/malformed status |

## Verification / exit

Run `cargo fmt --check`, `cargo check --locked`, `cargo test --locked email_autoconfiguration` and `cargo clippy --locked --all-targets`. Tests are inline Rust fixtures or include_str resources compiled only into tests. All tests avoid network. Phase is complete when multiple declarations/options, namespace contexts, errors/redirects and input limitations are covered and checks pass.

Do not change README, analyser behavior, other dependency versions, database/configuration, tabs/search or mail protocol code. Record implementation symbols in handoff if naming details change; preserve these contracts for phase 2.
