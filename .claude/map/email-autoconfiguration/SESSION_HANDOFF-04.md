# Latest email discovery behavior

Supersedes earlier notes on UI details and credential approval.

- Transport badges are beneath the protocol in the Check column. Non-standard service ports receive a yellow tag. XML-derived settings no longer repeat transport or username information in Result.
- Each Autodiscover endpoint has its own `Autodiscover XML (hostname)` section.
- State keeps an approved-domain vector, seeded with the target mail domain for discovery. A domain authorizes itself and subdomains with a dot boundary. Changing the target clears approvals.
- With supplied credentials, approved HTTPS destinations receive Basic authentication on the initial request, even without a 401 challenge. Redirect destinations are checked independently. HTTP never receives credentials.
- External domains requiring credentials have one `Approve domain` button on the result row. The button approves the displayed destination host and its subdomains, retries immediately, and services other pending checks covered by that approval. No dialog or extra explanatory UI text remains.
- Missing passwords still produce visible skipped status; the approval button is disabled without credentials. A supplied password remains available for another discovery run on the same target; target changes and cancellation retain existing secret-clearing behavior.
- This remains endpoint discovery and TCP reachability; no DAV principal/collection enumeration was added.

Validation: cargo fmt --check and cargo check --locked passed. Full suite: 314 passed, 13 ignored. Clippy all-targets completed with existing warning categories, no errors. Tests cover domain/subdomain boundaries, HTTP exclusion, missing credentials, initial request authorization, stale approval events, and servicing pending checks without authorizing another domain.

No commits or new release build. Local tracking only.
