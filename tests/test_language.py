import pytest

from darklens import pipeline
from darklens.models import Item
from darklens.nlp import language, multilingual
from tests.helpers import load_app

RU = "Продаю базу данных банка: 120 000 клиентов, почты и пароли, цена 0.5 BTC"
ES = "Vendo base de datos de un banco con correos y contraseñas de 50 000 clientes, precio 0.3 BTC"
ZH = "出售银行客户数据库，包含邮箱和密码，共50万条，价格0.5 BTC"


@pytest.mark.parametrize("text,code", [
    (RU, "ru"), (ES, "es"), (ZH, "zh"),
    ("Selling initial access to a telecom company", "en"),
    ("Banco de Chile claimed by a ransomware group", "en"),
    ("The group Альфа was mentioned once in this long English report about a breach of customer data", "en"),
    ("", "en"), ("12345 !!!", "en"),
])
def test_detect(text, code):
    assert language.detect(text) == code


@pytest.mark.parametrize("text,lang", [(RU, "ru"), (ES, "es"), (ZH, "zh")])
def test_translation_gives_the_security_words_and_keeps_indicators(text, lang):
    out = language.translate(text, lang)
    for word in ("selling", "database", "emails", "passwords", "BTC"):
        assert word in out, out
    assert language.detect(out) == "en"


def test_english_and_unsupported_languages_are_left_alone():
    assert language.translate("hello there", "en") == "hello there"
    assert language.translate("bonjour", "fr") == "bonjour"
    assert language.translate("", "ru") == ""


@pytest.mark.parametrize("text", [RU, ES, ZH])
def test_a_foreign_post_is_scored_only_with_translation_available(text):
    item = Item(source="t", kind="post", text=text)
    scored = pipeline.analyse(item)
    plain = pipeline.analyse(item, translate=False)
    assert scored.score >= 40 and scored.category == "credential_dump"
    assert scored.score > plain.score
    assert scored.translation and not plain.translation and plain.lang == scored.lang


def test_watchlist_and_indicators_are_read_from_the_original():
    a = pipeline.analyse(Item(source="t", kind="post", text="Продаю пароли сотрудников granite-bank.example, пишите на x@proton.me"),
                         watch_domains=["granite-bank.example"])
    assert "granite-bank.example" in a.iocs["domain"] and any(s.name == "Watchlist domain match" for s in a.signals)


def test_the_shipped_examples_improve_and_harmless_ones_stay_quiet():
    r = multilingual.score(multilingual.load())
    assert r["examples"] >= 30
    assert r["with_translation"]["threats_detected"] >= 24 > r["without_translation"]["threats_detected"]
    assert r["with_translation"]["false_alarms"] == 0


def test_api_reports_language_and_translation(monkeypatch):
    from fastapi.testclient import TestClient

    with TestClient(load_app(monkeypatch).app) as client:
        got = client.post("/api/analyse", json={"text": RU}).json()
        assert got["lang"] == "ru" and "database" in got["translation"]
        rows = client.get("/api/alerts").json()
        foreign = [r for r in rows if r["lang"] != "en"]
        assert {"ru", "es"} <= {r["lang"] for r in foreign}
        detail = client.get(f"/api/alerts/{foreign[0]['item_id']}").json()
        assert detail["translation"]
