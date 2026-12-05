# Connections, trends and other languages

Added in 0.5.0. All of it runs inside the free-tier server: no model download, no outside AI service. That choice has a
cost, and each section says what it is.

## Similar meaning (the Connections page)

Shared clues (the same wallet, email, address, file or poster) only find links that are written down. The second kind
of link finds alerts that **talk about the same thing in different words**.

How it works (`darklens/semantic.py`):

1. Each alert becomes a vector, an *embedding*, in two equal halves:
   - **words**: TF-IDF of words and word pairs, compressed with latent semantic analysis once there are 40 or more alerts;
   - **concepts**: about twenty security ideas and victim sectors from a hand-written list, so "stealer logs",
     "combolist" and "passwords for sale" count as the same idea. Rare concepts weigh more than common ones.
2. Similarity is the **cosine** of two vectors.
3. A link is drawn only when the score is at least 0.55, each alert is among the other's 3 closest, and there is
   something nameable in common (shown beside the link).
4. Chains are capped at 12 alerts, and similarity never merges two groups that each have their own shared clue.

Non-English posts are glossed into English first, so a Russian and an English post about stealer logs can link. Text a
source forbids re-publishing can set a concept but is never shown as a shared word.

**Limits.** This is not a neural sentence embedding: it knows the ideas on its list and words that co-occur, nothing
more. A link is a hint to check, not proof, and the threshold was chosen by eye on public breach and advisory text, not
measured against human judgement.

## The clearer map

Instead of one large canvas, the page shows one card per group, most serious first, nine at a time. Opening a group
draws it as rings around its most connected clue, with numbered alerts matched to a list that says why each one is
there. Maps draw at most the 24 most serious alerts; the list has them all. Solid lines are shared clues, dashed lines
are similar meaning, and each kind can be switched off.

## Trends and early warnings

The **Trends** page and `GET /api/analytics` (`darklens/trends.py`, pandas and scikit-learn) show threats over time,
severity, kinds, sources, countries, and the most seen IP addresses and websites.

Warnings compare the last 7 days with the 7 before:

| Warning | When |
| --- | --- |
| A kind of threat, or claims against a sector, jumped | at least 5 this week, at least double last week and at least 4 more |
| A ransomware group not seen before | first claim is within this week, and claims go back two weeks or more |
| Most claimed country | ransomware claims in the last 30 days |

Rules that keep it honest:

- Demo and real alerts are never mixed. With no real data the page says the figures are made up.
- Indicator-feed entries are counted apart: there are thousands and they are kept only 14 days.
- No week-on-week comparison until there are two weeks of history and at least 10 items last week.
- Dates are the ones sources give. A quiet week can also mean a source was down or a key was missing.
- Indicators from sources that forbid re-publishing are left out of the top lists.

### Forecast

A Poisson regression on daily counts (scikit-learn) predicts the next 14 days, for all threats and for ransomware
claims. It needs 21 days and 20 items. Before using it, DarkLens hides the last 7 days, predicts them, and compares the
error with simply repeating the previous week's average. **If the simple average does better, it is used instead**, and
the page names the method and its typical daily error.

**Limits.** It sees only a straight trend: no seasons, weekends or news events. It forecasts what DarkLens will
*collect*, which also depends on the sources, not what attackers will do.

## Other languages

`darklens/nlp/language.py` guesses each post's language and shows a badge (RU, ES, ZH...). For **Russian, Spanish and
Chinese** it replaces security vocabulary with English from a built-in glossary, and the classifier and rules read that.
Indicators, passwords and watchlist entries are read from the original text. Other languages get a badge only, and the
report says the score may be too low.

Measured with `python -m darklens eval --multilingual` on 42 short posts (33 threats, 9 harmless):

| | Without translation | With translation |
| --- | --- | --- |
| Threats that raised an alert | 4 of 33 | 27 of 33 |
| Threats rated Medium or higher | 1 | 25 |
| Right type of threat | 4 | 26 |
| Harmless posts that raised an alert | 0 of 9 | 0 of 9 |

Language was guessed correctly for 40 of 42.

**Do not quote these as real-world accuracy.** The posts were written by an AI assistant, the same author as the
glossary, and no native speaker checked them. Separate probing with ordinary news sentences found two false alarms: a
Russian one (fixed) and a Chinese password-advice sentence that still raises a Low alert. A glossary is not
translation: word order, negation and slang are lost, and a saved alert rule finds a translated post by its type more
reliably than by its words.
