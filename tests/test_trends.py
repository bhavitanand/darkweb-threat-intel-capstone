from datetime import datetime, timedelta, timezone

from darklens import trends
from tests.helpers import load_app

NOW = datetime(2026, 12, 20, 12, tzinfo=timezone.utc)


def alert(days_ago, category="ransomware_leak", severity="high", demo=False, **extra):
    base = {"category": category, "severity": severity, "source": "ransomware.live", "kind": "leak_claim", "country": "US",
            "org": "Acme", "actor": "oldgroup", "title": "claim", "text": "", "demo": demo, "restricted": False, "iocs": {},
            "seen_at": (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%d")}
    return base | extra


def steady(per_day=2, days=40):
    return [alert(d) for d in range(days) for _ in range(per_day)]


def test_a_jump_against_hospitals_and_a_new_group_are_reported():
    rows = steady()
    rows += [alert(d, org=f"City Hospital {d}", actor="oldgroup") for d in (8, 9, 10, 11)]
    rows += [alert(d % 6, org=f"North Hospital {d}", actor="oldgroup") for d in range(12)]
    rows += [alert(1, actor="BrandNew")]
    got = trends.report(rows, now=NOW)["warnings"]
    texts = [w["text"] for w in got["items"]]
    assert got["comparable"]
    assert "Ransomware claims against healthcare: 4 last week, 12 this week." in texts
    assert any("BrandNew" in t for t in texts) and not any("oldgroup" in t for t in texts)
    assert any(t.startswith("Most claimed country for ransomware in the last 30 days: US") for t in texts)


def test_steady_data_raises_no_jump():
    got = trends.report(steady(), now=NOW)["warnings"]
    assert got["comparable"] and not [w for w in got["items"] if w["type"] != "top_country"]


def test_thin_history_does_not_cry_wolf():
    got = trends.report([alert(d % 5) for d in range(30)], now=NOW)["warnings"]
    assert not got["comparable"] and got["note"]
    assert not [w for w in got["items"] if w["type"] in ("jump", "new_group")]


def test_demo_and_real_are_never_mixed():
    rows = [alert(1), alert(1, demo=True), alert(2, demo=True)]
    assert trends.report(rows, now=NOW)["data"] == "real" and trends.report(rows, now=NOW)["totals"]["threats"] == 1
    assert trends.report(rows, now=NOW, data="demo")["totals"]["threats"] == 2
    assert trends.report(rows[1:], now=NOW)["data"] == "demo"


def test_counts_leave_out_the_indicator_feed_bad_dates_and_restricted_indicators():
    rows = [
        alert(0, severity="critical"), alert(40), alert(1, seen_at="not a date"), alert(-30),
        alert(1, category="ioc_feed", kind="ioc", source="threatfox", iocs={"ipv4": ["203.0.113.9"]}),
        alert(1, restricted=True, iocs={"domain": ["secret.example"]}),
        alert(1, iocs={"domain": ["shown.example", "shown.example"]}),
    ]
    got = trends.report(rows, days=30, now=NOW)
    assert got["totals"] == {"threats": 3, "serious": 3, "indicator_feed": 1, "older": 1, "undated": 1}
    assert got["top_ips"] == [{"name": "203.0.113.9", "count": 1}]
    assert got["top_domains"] == [{"name": "shown.example", "count": 1}]
    assert len(got["timeline"]) == 30 and got["timeline"][-1]["critical"] == 1


def test_forecast_needs_history_and_follows_a_rise():
    short = trends.report([alert(d) for d in range(10)], now=NOW)["forecast"]["all"]
    assert short["available"] is False and "21 days" in short["note"]
    rising = [alert(d) for d in range(1, 43) for _ in range((43 - d) // 4 + 1)]
    got = trends.report(rising, now=NOW)["forecast"]["all"]
    assert got["available"] and got["direction"] == "increasing" and got["method"].startswith("trend line")
    assert len(got["forecast"]) == 14 and got["forecast"][0]["date"] == "2026-12-20"
    assert all(0 <= p["count"] <= 2 * max(h["count"] for h in got["history"]) for p in got["forecast"])
    flat = trends.report(steady(), now=NOW)["forecast"]["all"]
    assert flat["direction"] == "steady" and flat["typical_error_per_day"] <= flat["baseline_error_per_day"]


def test_no_data_at_all():
    got = trends.report([], now=NOW)
    assert got["totals"]["threats"] == 0 and got["first_seen"] is None and got["warnings"]["items"] == []
    assert got["forecast"]["all"]["available"] is False


def test_api(monkeypatch):
    from fastapi.testclient import TestClient

    with TestClient(load_app(monkeypatch).app) as client:
        got = client.get("/api/analytics?days=90").json()
        assert got["data"] == "demo" and got["days"] == 90 and got["totals"]["threats"] > 0
        assert client.get("/api/analytics?days=100000").json()["days"] == 90
        assert client.get("/api/analytics?days=1").json()["days"] == 7
        assert client.get("/api/analytics?data=mixed").status_code == 400
        assert client.get("/api/analytics?data=real").json()["totals"]["threats"] == 0


def test_the_light_query_gives_the_same_report_as_whole_alerts(monkeypatch):
    from fastapi.testclient import TestClient

    api = load_app(monkeypatch)
    with TestClient(api.app):
        full = api._with_iocs(api._rows())
        for data in ("demo", "real"):
            assert trends.report(api._trend_rows(), days=90, data=data) == trends.report(full, days=90, data=data)
        assert not any("signals" in r or "probs" in r for r in api._trend_rows())


def test_file_names_stored_earlier_are_not_listed_as_websites():
    got = trends.report([alert(1, iocs={"domain": ["fa-solid-700.ttf", "evil.example"]})], now=NOW)
    assert got["top_domains"] == [{"name": "evil.example", "count": 1}]
