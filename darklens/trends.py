"""Is something getting worse? Counts over time, early warnings and a short forecast, using pandas and scikit-learn.

Honesty rules, because a trend over thin data is worse than none:
* demo and real alerts are never mixed;
* indicator-feed entries (thousands, kept only 14 days) are counted separately, never in trends;
* a week is compared with the week before only when the history reaches back that far;
* the forecast is tested against simply repeating last week's average, and the simpler one is used when it does better.
Dates are the date the source gives an item, so a quiet week can also mean a source was down.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

import numpy as np
import pandas as pd
from sklearn.linear_model import PoissonRegressor

from . import semantic
from .extract.iocs import is_file_name

SEVERITIES = ("critical", "high", "medium", "low")
MIN_JUMP_COUNT = 5        # a warning needs at least this many this week ...
MIN_JUMP_RATIO = 2.0      # ... at least this many times last week's ...
MIN_JUMP_EXTRA = 4        # ... and at least this many more
MIN_PREVIOUS_TOTAL = 10   # below this, last week is too thin to compare with (the collector may have just started)
FORECAST_MIN_DAYS = 21
FORECAST_MIN_EVENTS = 20
BACKTEST_DAYS = 7
HORIZON_DAYS = 14

CATEGORY_NAMES = {
    "ransomware_leak": "Ransomware claims", "credential_dump": "Stolen login and data breach reports",
    "exploit_sale": "Exploit and access sales", "phishing_kit": "Phishing reports", "malware_sale": "Malware offers",
    "carding_fraud": "Card fraud posts", "threat_chatter": "Threat chatter", "known_exploited": "Actively exploited flaws",
    "uncertain": "Unclear posts",
}


def _frame(rows: list[dict]) -> pd.DataFrame:
    cols = ["category", "severity", "source", "kind", "country", "org", "actor", "title", "text", "seen_at", "demo",
            "restricted", "iocs"]
    df = pd.DataFrame([{c: r.get(c) for c in cols} for r in rows], columns=cols)
    # Only the date part is used: sources give dates in several shapes and with or without a time.
    df["day"] = pd.to_datetime(df["seen_at"].fillna("").astype(str).str[:10], format="%Y-%m-%d", errors="coerce")
    for c in ("country", "org", "actor", "title", "text", "source", "kind"):
        df[c] = df[c].fillna("").astype(str)
    df["category"] = df["category"].fillna("uncertain").astype(str)
    df["severity"] = df["severity"].fillna("low").astype(str)
    df["demo"] = df["demo"].fillna(False).astype(bool)
    df["restricted"] = df["restricted"].fillna(False).astype(bool)
    return df


def _top(values, n: int = 8) -> list[dict]:
    return [{"name": k, "count": int(v)} for k, v in sorted(Counter(values).items(), key=lambda kv: (-kv[1], kv[0]))[:n]]


def _timeline(df: pd.DataFrame, today: pd.Timestamp, days: int) -> list[dict]:
    index = pd.date_range(today - pd.Timedelta(days=days - 1), today)
    table = (df.groupby(["day", "severity"]).size().unstack(fill_value=0) if len(df) else pd.DataFrame())
    table = table.reindex(index=index, columns=list(SEVERITIES), fill_value=0).fillna(0).astype(int)
    return [{"date": d.strftime("%Y-%m-%d"), **{s: int(table.at[d, s]) for s in SEVERITIES},
             "total": int(table.loc[d].sum())} for d in index]


def warnings(df: pd.DataFrame, today: pd.Timestamp) -> dict:
    """Plain-sentence early warnings: the last 7 days (today included) against the 7 before."""
    week, fortnight = today - pd.Timedelta(days=6), today - pd.Timedelta(days=13)
    this = df[(df.day >= week) & (df.day <= today)]
    last = df[(df.day >= fortnight) & (df.day < week)]
    comparable = bool(len(df)) and df.day.min() <= fortnight and len(last) >= MIN_PREVIOUS_TOTAL
    items: list[dict] = []

    def jump(label: str, now: int, before: int, key: str):
        if now >= MIN_JUMP_COUNT and now >= MIN_JUMP_RATIO * before and now - before >= MIN_JUMP_EXTRA:
            items.append({"type": "jump", "key": key, "this_week": now, "last_week": before,
                          "text": f"{label}: {before} last week, {now} this week."})

    if comparable:
        for category, name in CATEGORY_NAMES.items():
            if category != "uncertain":
                jump(name, int((this.category == category).sum()), int((last.category == category).sum()), category)

        def by_sector(frame: pd.DataFrame, category: str) -> Counter:
            part = frame[frame.category == category]
            return Counter(s for r in part.itertuples() for s in semantic.sectors(f"{r.title} {r.org} {r.text}"))

        for category, lead in (("ransomware_leak", "Ransomware claims"), ("credential_dump", "Data breach reports")):
            now, before = by_sector(this, category), by_sector(last, category)
            for sector, n in sorted(now.items()):
                jump(f"{lead} against {sector}", int(n), int(before.get(sector, 0)), f"{category}:{sector}")

    # A ransomware group seen for the first time. Needs a stretch of earlier history, or every group would be "new".
    claims = df[(df.kind == "leak_claim") & (df.actor != "")]
    if len(claims) and claims.day.min() <= fortnight:
        first = claims.groupby(claims.actor.str.lower()).day.min()
        for key in sorted(first[first >= week].index)[:5]:
            mine = claims[claims.actor.str.lower() == key]
            n = len(mine)
            items.append({"type": "new_group", "key": key, "this_week": n, "last_week": 0,
                          "text": f"A ransomware group DarkLens has not seen before appeared: {mine.actor.iloc[0]} "
                                  f"({n} claim{'s' if n != 1 else ''})."})

    month = df[(df.day >= today - pd.Timedelta(days=29)) & (df.day <= today) & (df.category == "ransomware_leak")
               & (df.country != "")]
    top = _top(month.country.str.upper(), 1)
    if top:
        items.append({"type": "top_country", "key": top[0]["name"], "this_week": top[0]["count"], "last_week": None,
                      "text": f"Most claimed country for ransomware in the last 30 days: {top[0]['name']} "
                              f"({top[0]['count']} claim{'s' if top[0]['count'] != 1 else ''})."})
    note = "" if comparable else ("There is not yet enough history to compare this week with last week. "
                                  "It needs two weeks of collected data.")
    return {"comparable": comparable, "note": note, "items": items}


def _fit(values: np.ndarray, horizon: int) -> np.ndarray:
    model = PoissonRegressor(alpha=1.0, max_iter=1000)
    x = (np.arange(len(values) + horizon) / 7.0).reshape(-1, 1)  # time in weeks
    model.fit(x[: len(values)], values)
    predicted = model.predict(x[len(values):])
    # A straight line on a log scale can run away; never predict more than twice the busiest day seen.
    return np.minimum(predicted, max(values.max(), 1) * 2.0)


def forecast(days: pd.Series, today: pd.Timestamp) -> dict:
    """Daily volume for the next two weeks. Today is left out because it is not over."""
    end = today - pd.Timedelta(days=1)
    days = days[(days <= end) & (days >= today - pd.Timedelta(days=60))]
    span = int((end - days.min()).days) + 1 if len(days) else 0
    if span < FORECAST_MIN_DAYS or len(days) < FORECAST_MIN_EVENTS:
        return {"available": False,
                "note": f"A forecast needs at least {FORECAST_MIN_DAYS} days of history and {FORECAST_MIN_EVENTS} "
                        f"items; there are {span} days and {len(days)} items."}
    series = days.value_counts().reindex(pd.date_range(days.min(), end), fill_value=0).sort_index()
    values = series.to_numpy(dtype=float)
    train, held = values[:-BACKTEST_DAYS], values[-BACKTEST_DAYS:]
    trend_error = float(np.mean(np.abs(_fit(train, BACKTEST_DAYS) - held)))
    flat_error = float(np.mean(np.abs(train[-7:].mean() - held)))
    use_trend = trend_error < flat_error
    ahead = _fit(values, HORIZON_DAYS) if use_trend else np.full(HORIZON_DAYS, values[-7:].mean())
    last_week, next_week = float(values[-7:].sum()), float(ahead[:7].sum())
    if next_week > last_week * 1.15 and next_week - last_week >= 3:
        direction = "increasing"
    elif next_week < last_week * 0.85 and last_week - next_week >= 3:
        direction = "decreasing"
    else:
        direction = "steady"
    return {
        "available": True,
        "method": "trend line (Poisson regression)" if use_trend else "recent average (a trend line tested worse)",
        "typical_error_per_day": round(trend_error if use_trend else flat_error, 1),
        "baseline_error_per_day": round(flat_error, 1),
        "direction": direction,
        "last_7_days": int(last_week),
        "next_7_days": int(round(next_week)),
        "history": [{"date": d.strftime("%Y-%m-%d"), "count": int(v)} for d, v in series.items()],
        "forecast": [{"date": (end + pd.Timedelta(days=i + 1)).strftime("%Y-%m-%d"), "count": round(float(v), 1)}
                     for i, v in enumerate(ahead)],
    }


def report(rows: list[dict], days: int = 30, data: str = "auto", now: datetime | None = None) -> dict:
    today = pd.Timestamp((now or datetime.now(timezone.utc)).date())
    df = _frame(rows)
    if data == "auto":
        data = "real" if (~df.demo).any() else "demo"
    df = df[df.demo == (data == "demo")]
    undated = int(df.day.isna().sum())
    df = df[df.day.notna() & (df.day <= today)]
    feed = df[df.category == "ioc_feed"]
    threats = df[df.category != "ioc_feed"]
    start = today - pd.Timedelta(days=days - 1)
    window = threats[threats.day >= start]

    indicators: dict[str, Counter] = {"ipv4": Counter(), "domain": Counter()}
    for r in df[df.day >= start].itertuples():
        if r.restricted:  # a source that forbids re-publishing: its indicators are not aggregated either
            continue
        for kind, counter in indicators.items():
            values = set(r.iocs.get(kind, []) if isinstance(r.iocs, dict) else [])
            # Alerts stored before file names were recognised may still list one as a website.
            counter.update(v for v in values if kind != "domain" or not is_file_name(v))

    series = {"all": forecast(threats.day, today),
              "ransomware": forecast(threats[threats.category == "ransomware_leak"].day, today)}
    return {
        "data": data, "days": days, "as_of": today.strftime("%Y-%m-%d"),
        "first_seen": threats.day.min().strftime("%Y-%m-%d") if len(threats) else None,
        "totals": {"threats": int(len(window)), "serious": int(window.severity.isin(["critical", "high"]).sum()),
                   "indicator_feed": int((feed.day >= start).sum()), "older": int(len(threats) - len(window)),
                   "undated": undated},
        "timeline": _timeline(threats, today, days),
        "severity": {s: int((window.severity == s).sum()) for s in SEVERITIES},
        "categories": _top(window.category),
        "sources": _top(df[df.day >= start].source),
        "countries": _top(window.country[window.country != ""].str.upper()),
        "top_ips": [{"name": k, "count": v} for k, v in sorted(indicators["ipv4"].items(), key=lambda kv: (-kv[1], kv[0]))[:8]],
        "top_domains": [{"name": k, "count": v} for k, v in sorted(indicators["domain"].items(), key=lambda kv: (-kv[1], kv[0]))[:8]],
        "warnings": warnings(threats, today),
        "forecast": series,
    }
