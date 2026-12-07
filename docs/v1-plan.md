# DarkLens 1.0 plan (draft for the team)

Status: **proposal, not agreed.** Effort figures are rough guesses. There is no fixed date: each step ships when its
"done when" is met, and 1.0 ships when all the gates pass.

## What 1.0 should mean

0.x showed that the product works. 1.0 should show that it can be **trusted**: measured on real text, stable to build on,
and safe to rely on. It stays on the free Render and Vercel plans, and the deployed site stays the demo.

## Release steps

| Version | Theme | Done when | Rough effort |
| --- | --- | --- | --- |
| 0.6 | Solid ground | 0.5 verified live, data persists, sources on, known security gaps closed | 1 week |
| 0.7 | Real data and honest numbers | Every class that can be measured has a published real-text result | 3 to 5 weeks, mostly collecting |
| 0.8 | Stable platform | `/api/v1` frozen, stronger sign-in, background jobs | 2 to 3 weeks |
| 0.9 | Better detection and outside review | Models compared fairly, review findings fixed | 2 to 3 weeks |
| 1.0 | Release | All gates below pass; no new features | 1 week |

### 0.6: solid ground
- Check that the live site runs the latest code, and note how to roll back.
- Confirm `DATABASE_URL`, the Ransomware.live and abuse.ch keys, and the email sender are set on Render.
- Back up the database and test a restore.
- Add a Content-Security-Policy; check the rate limit behind Render; upgrade Vite and Vitest.
- Lock Python dependency versions, so a new upstream release cannot break a deploy (it happened with `opentelemetry-api`).
- Build the Docker image in CI.
- Re-score stored alerts so no old evidence holds an unmasked password.

### 0.7: real data and honest numbers
- Collect 30 or more public, real examples for each unmeasured class, kept apart from training.
- Collect real non-English posts to replace the machine-written ones.
- Have people label a sample, and report agreement with the machine labels.
- Run a second untouched test, then retrain, then recalibrate severity.
- Check the forecast against what actually arrived, and have a person judge a sample of similar-meaning links.
- Publish a per-class table with sample sizes, including the poor results.

### 0.8: stable platform
- Version the API as `/api/v1`, with a written deprecation rule and contract tests.
- Add a second factor or social sign-in; bind sign-in links to the browser that asked for them.
- Move collection and notifications to a job queue stored in Postgres (no extra paid service).
- Add database migrations, structured logs, error tracking and a public status line.

### 0.9: better detection and outside review
- Compare a small transformer with TF-IDF on the same split. Adopt it only if it is clearly better **and** fits the free
  server; it can be trained elsewhere.
- Add the remaining sources whose free keys we hold (OTX, VirusTotal, GreyNoise, Shodan or Censys), within their terms.
- Get someone outside the team to review security. Fix what they find.

## Gates for 1.0

1. Real-text accuracy published for every class, including a second untouched test and a human-checked sample.
2. `/api/v1` is stable and documented.
3. Sign-in needs more than an inbox, and more than one server process would be safe.
4. Key-dependent sources are live and their terms honoured on the page.
5. An outside security review is done, with no open high or medium findings.
6. A fresh install, an upgrade from 0.5 data and a restore from backup all work.

If a class cannot get enough real examples, either say so on the site and ship without a claim for it, or hold 1.0.
**The team should decide which now**: the current gate says hold.

## Side track, not required for 1.0

- **Tor crawler:** only after written supervisor approval for each host, run from a disposable VM or container, read-only,
  never logging in or buying. This needs a machine other than Render and may cost money.
- **Honeypot or canary credentials:** a separate experiment on isolated infrastructure. It measures attacks on a decoy,
  not what is sold on forums.

## Who needs to do what

| Needs a person | Needs code |
| --- | --- |
| API keys and accounts | Pinning, CI image build, CSP |
| Collecting and labelling real text | API versioning, job queue, migrations |
| Supervisor approval for crawling | Sign-in upgrade |
| Finding an outside reviewer | Model comparison and retraining |

Owners are not assigned yet.

## Open questions
1. Ship 1.0 with some classes marked "not measured", or wait?
2. Who owns data collection? It is the slowest part, so it should start first.
