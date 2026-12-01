# Email autoconfiguration refinement status

This supersedes earlier UI and discovery notes where they conflict.

- DNS SRV requests run concurrently and publish individual spinner/result updates. Missing records disappear.
- The module uses the connection analyser table styling and padding. Tooltips, explanatory prose, clear-password control, MX lookup, no-endpoint rows, and completed unprobed rows are removed.
- Password appears after input is supplied; username appears only with a password and defaults dynamically to the entered email address when its override is empty.
- Autoconfig HTTP fallback starts only after its matching HTTPS attempt fails to produce configuration.
- Autodiscover POX, MobileSync, and HTTP redirect stages are grouped into one visible check per endpoint. Distinct XML schemas still require separate internal requests; credential approval remains scoped to an exact request.
- Check labels distinguish IMAP/IMAPS and equivalent protocol variants. Green TLS badges appear at the very left of the Check cell. Explicitly advertised STARTTLS uses a separate `STARTTLS supported` badge; guessed capabilities do not receive that badge. These describe discovered configuration, not a TLS negotiation test.
- Reachability reads `Port Reachable` or `No Connection`. Missing credentials remain visible as `Skipped — password not supplied`.
- Admin Required text is brighter. Module title is Email Autoconfiguration Check.

Validation: full suite passed with 311 passed and 13 ignored; screenshot generator passed; cargo fmt --check and cargo check --locked passed after the final changes. Clippy all-targets completed with warnings and no errors. Latest screenshot was visually inspected for badge position, transport distinction, and grouped Autodiscover presentation.

All changes remain uncommitted. Tracking is local. No new release executable was built after these refinements. Live domain feedback remains welcome.
