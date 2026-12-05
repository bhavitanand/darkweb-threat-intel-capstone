# Threat model

What we protect, who might attack it, and what stops them. Written for v0.3, updated for v0.5; update it whenever a feature changes who can send what to whom.

## What is worth protecting
| Asset | Why it matters |
| --- | --- |
| Visitors' private watchlists (domains, emails, products) | They reveal what an organisation fears or runs |
| Sign-in links, session tokens, API keys | Anyone holding one acts as that person |
| Text from sources that forbid re-publishing | A leak breaks their terms |
| Availability of the free-tier API | One visitor must not take the site down for others |
| Our own outbound requests (webhooks, feeds, email) | They must not be turned against third parties or our own network |

## Who might attack, and how
| Threat | Control |
| --- | --- |
| Guessing or replaying a sign-in link | 256-bit random token, stored only as a hash, one use, 15 minutes, 5 requests per address per hour; the response is identical for any address so it cannot be used to find who has an account |
| Stealing a session or API key from the database | Only hashes are stored; keys are shown once; sessions expire after 30 days, at most 10 per person; deleting the account removes everything |
| Reading another person's workspace | Every workspace query is keyed by the signed-in user's own workspace id taken from the session, never from the request; tests sign in as two users and try to cross over |
| Webhook abuse (SSRF: making the server call internal addresses) | https only, host must resolve to a public address, checked again at send time, no redirects followed, short timeout, at most 10 sends per run |
| Pointing a connector at someone else's service (v0.4) | Each connector only accepts its own service's addresses (hooks.slack.com, discord.com/api/webhooks, webhook.office.com, logic.azure.com, powerplatform.com), on top of every webhook check above |
| Reading a connector address back (it lets anyone post to that channel) | The API returns it masked (first 32 and last 4 characters); only the owner's workspace can test or remove it |
| Hostile alert rules (v0.4) | Prompts are capped at 300 characters, a spec edited in the browser is cleaned on the server (known keys only, sizes and patterns checked), at most 20 rules each, and the parser has no unbounded patterns; `POST /api/rules/parse` stores nothing and counts against the read rate limit |
| Header or log injection through titles, names or webhook text | Control characters are stripped before anything is sent or logged; spreadsheet formulas are neutralised in CSV |
| Regular-expression denial of service | Every pattern is bounded; 20,000-character inputs are timed in tests |
| Spamming sign-in emails to a victim | Per-address hourly cap plus per-client write rate limit |
| Flooding the free-tier API | Per-client rate limits (reads and writes), a 512 KB limit on every body, paging limits |
| Triggering a live collection | `POST /api/ingest` live mode refused unless `INGEST_TOKEN` is set; compared in constant time |
| Reading hidden source text through search or export | Such text is excluded in the database query, not just hidden in the UI; tests on real data enforce it |
| Poisoned feeds (malformed or hostile data from a source) | Collectors treat every field as untrusted: type-checked, length-capped, one bad item never stops a run |
| Clickjacking, sniffing, third-party tracking | Security headers on the site and the API, a strict policy on evidence packs, bundled fonts, no third-party requests from the browser |
| Vulnerable dependencies or code | CI tests, CodeQL (Python and TypeScript) on every push and weekly |

## Known limits (not defended, said plainly)
- **One server process.** Rate limits and caches live in memory, so they reset on restart and do not span several workers.
- **Email is the identity.** Anyone who controls an inbox controls the account; there is no second factor.
- **The public alert feed is open to everyone.** Only private workspace features sit behind sign-in.
- **A compromised host** (Render, Vercel, Neon) would expose what we store. We keep as little as we can: no passwords, no plaintext keys, masked credentials, short snippets.
- **The shared watchlist** is publicly readable, so it must never hold confidential data. On a public server it is read-only.
- **Rate limits behind a proxy** rely on `CF-Connecting-IP` (set by Cloudflare, in front of Render). That has not been checked against the live deployment; without a proxy that sets it, the header can be forged.
- **A sign-in link signs in whoever opens it.** Someone could send you a link for *their* workspace, and what you then add would be visible to them.
- **Webhook names are resolved twice** (check, then send), so a hostile name server could change the answer in between; https certificate checking limits what that reaches.
- **The website has no Content-Security-Policy**, and its session token is in browser storage, so a script injection there would be serious. None was found.
- **Alerts stored before 0.5.0** may still hold a leaked password inside their stored evidence. It is masked whenever served, and replaced when the item is re-scored.
- **Build tools** (Vite, Vitest) have advisories whose fixes need major upgrades. They do not ship to visitors.

## Penetration test, 5 December 2026

Automated testing during development, against a **local copy only**; the deployed site was not touched. It covered sign-in and access
control between two users, API keys, webhook and connector address tricks (SSRF), hostile input on the public and workspace endpoints,
regular-expression timing, oversized bodies, headers, vote stuffing, committed secrets and dependency advisories
(`pip-audit` and `npm audit`: none in what ships). It is not an independent audit.

| Severity | Finding | State |
| --- | --- | --- |
| High | Leaked passwords quoted in stored and served rule evidence | Fixed |
| High | Anyone could write the shared watchlist and change everyone's scores | Fixed |
| Medium | No request body size limit (memory exhaustion) | Fixed |
| Medium | Feed links not checked (`javascript:` could become clickable) | Fixed |
| Medium | Rate limit dodged by forging `X-Forwarded-For` | Fixed behind Cloudflare; unverified live |
| Low | Server error on three kinds of input; validation errors echoed input back | Fixed |
| Low | One visitor could vote many times by changing browser name | Fixed |
| Low | No protective headers on the API and evidence pack | Fixed |

Held up: sign-in links work once; one user cannot read or delete another's data; API keys cannot write; private,
loopback and metadata addresses are refused for webhooks; no slow regular expression was found.

Regression tests: `tests/test_security.py`.
