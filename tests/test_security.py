"""Regression tests for what the local penetration test of 5 December 2026 found."""
import pytest

from darklens import accounts, trends
from darklens.models import Item, safe_url
from darklens.nlp import language
from darklens.store import db
from tests.helpers import load_app


@pytest.fixture
def client(monkeypatch):
    from fastapi.testclient import TestClient

    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.delenv("PUBLIC_WATCHLIST", raising=False)
    with TestClient(load_app(monkeypatch, AUTH_DEV_LINKS="1").app, raise_server_exceptions=False) as c:
        yield c


def signed_in(client):
    link = client.post("/api/auth/request", json={"email": "a@example.com"}).json()["dev_link"]
    token = client.post("/api/auth/verify", json={"token": link.split("token=")[1]}).json()["token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.parametrize("body", [b'{"text": 1e999}', b'{"text": "\\ud800"}', b'{"text": 5, "\\ud800": 1}', b"{", b"\xff\xfe"])
def test_unprintable_input_is_a_400_class_answer_not_a_crash(client, body):
    r = client.post("/api/analyse", content=body, headers={"Content-Type": "application/json"})
    assert 400 <= r.status_code < 500


def test_a_validation_error_does_not_echo_the_input_back(client):
    r = client.post("/api/analyse", json={"text": "S" * 30000})
    assert r.status_code == 422 and len(r.content) < 500
    assert r.json()["detail"][0]["ctx"] == {"max_length": 20000}  # the website uses this to explain the limit


def test_oversized_bodies_are_refused(client):
    huge = b'{"text":"' + b"a" * 700_000 + b'"}'
    assert client.post("/api/analyse", content=huge, headers={"Content-Type": "application/json"}).status_code == 413
    chunks = (b"a" * 100_000 for _ in range(8))  # no declared length
    assert client.post("/api/analyse", content=chunks, headers={"Content-Type": "application/json"}).status_code == 413
    assert client.post("/api/analyse", json={"text": "я" * 20000}).status_code == 200


@pytest.mark.parametrize("url", ["https://" + "a" * 70 + ".com/", "https://..", "https://①②③..x/"])
def test_an_impossible_webhook_host_is_refused_cleanly(client, url):
    assert client.put("/api/workspace/settings", json={"webhook_url": url}, headers=signed_in(client)).status_code == 400
    assert accounts.check_webhook_url(url)


def test_security_headers(client):
    first = client.get("/api/alerts").json()[0]["item_id"]
    page = client.get(f"/api/alerts/{first}/evidence")
    assert "default-src 'none'" in page.headers["content-security-policy"]
    for r in (page, client.get("/api/health"), client.get("/")):
        assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"


@pytest.mark.parametrize("url", ["javascript:alert(1)", "JaVaScRiPt:alert(1)", " javascript:alert(1)", "data:text/html,x",
                                 "vbscript:x", "//evil.example", "http://", None, 5])
def test_only_web_links_are_kept(url):
    assert safe_url(url) == ""


def test_a_script_link_already_stored_is_never_served(client):
    con = db.connect()
    first = client.get("/api/alerts").json()[0]["item_id"]
    con.execute("UPDATE items SET url=? WHERE id=?", ("javascript:alert(1)", first))
    con.commit()
    assert client.get(f"/api/alerts/{first}").json()["url"] == ""
    assert "javascript:" not in client.get("/api/export/alerts.csv").text
    assert Item(source="s", kind="post", text="t", url="javascript:alert(1)").url == ""
    assert Item(source="s", kind="post", text="t", url="https://ok.example/a").url == "https://ok.example/a"


def test_changing_the_browser_name_does_not_add_votes(client):
    first = client.get("/api/alerts").json()[0]["item_id"]
    for i in range(5):
        counts = client.post(f"/api/alerts/{first}/feedback", json={"verdict": "correct"}, headers={"User-Agent": f"bot{i}"}).json()
    assert counts == {"correct": 1, "wrong": 0}


@pytest.mark.parametrize("env", [{"RENDER": "true"}, {"TRUST_PROXY": "1"}])
def test_the_shared_watchlist_is_read_only_on_a_public_server(client, monkeypatch, env):
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    r = client.post("/api/watchlist", json={"kind": "product", "value": "the"})
    assert r.status_code == 403 and client.get("/api/watchlist").status_code == 200
    monkeypatch.setenv("PUBLIC_WATCHLIST", "1")
    assert client.post("/api/watchlist", json={"kind": "product", "value": "fortinet"}).status_code == 200


def test_behind_cloudflare_a_forged_forwarded_header_does_not_dodge_the_rate_limit(monkeypatch):
    from fastapi.testclient import TestClient

    app = load_app(monkeypatch, TRUST_PROXY="1", RATE_LIMIT_PER_MIN="3").app
    with TestClient(app) as c:
        codes = [c.get("/api/stats", headers={"CF-Connecting-IP": "198.51.100.7", "X-Forwarded-For": f"10.0.0.{i}"}).status_code
                 for i in range(5)]
    assert codes == [200, 200, 200, 429, 429]


@pytest.mark.parametrize("text", [
    "Банк сообщил об атаке на свои серверы в прошлом году и опубликовал отчет",
    "Новая картина художника выставлена в музее города, вход свободный",
])
def test_russian_news_about_an_attack_is_not_a_threat_of_one(text):
    out = language.translate(text, "ru")
    assert "we will attack" not in out and "credit card" not in out


def test_trends_survive_rows_with_missing_fields():
    import json
    from datetime import datetime, timezone

    row = {"category": None, "severity": None, "source": None, "demo": None, "iocs": float("nan"), "seen_at": "2026-12-01"}
    got = trends.report([row, {}, {"seen_at": None}], now=datetime(2026, 12, 5, tzinfo=timezone.utc))
    json.dumps(got, allow_nan=False)
    assert got["totals"]["threats"] == 1


LEAK = "Database dump, 2 million rows, emails and hashes: alice@granite-bank.example:Winter2026! bob@granite-bank.example:Passw0rd1 carol@granite-bank.example:Qwerty123"


def test_leaked_passwords_never_reach_evidence_storage_or_any_reply(client):
    from darklens import pipeline

    con = db.connect()
    pipeline.run(con=con, items=[Item(source="forum:demo", kind="post", title="dump dave@x.example:Hunter2222", text=LEAK)])
    stored = " ".join(str(tuple(r)) for t in ("items", "alerts", "iocs") for r in con.execute(f"SELECT * FROM {t}"))
    served = client.get("/api/alerts?limit=5000").text + client.get("/api/export/alerts.csv").text + client.get("/api/export/stix.json").text
    for row in client.get("/api/alerts?limit=5000").json():
        served += client.get(f"/api/alerts/{row['item_id']}/evidence").text
    for secret in ("Winter2026", "Passw0rd1", "Qwerty123", "Hunter2222"):
        assert secret not in stored and secret not in served, secret
    assert "alice@granite-bank.example:W***" in served  # still recognisable as a leaked login


def test_evidence_stored_before_the_fix_is_masked_when_served(client):
    import json

    con = db.connect()
    first = client.get("/api/alerts").json()[0]["item_id"]
    old = [{"name": "DL-CRD-001 x", "score": 80, "why": "w", "evidence": "alice@granite-bank.example:Winter2026!", "full": False}]
    con.execute("UPDATE alerts SET signals=? WHERE item_id=?", (json.dumps(old), first))
    con.commit()
    assert "Winter2026" not in client.get(f"/api/alerts/{first}").text + client.get(f"/api/alerts/{first}/evidence").text
