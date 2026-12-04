from darklens import semantic
from tests.helpers import load_app


def row(i, title, text="", **extra):
    return {"id": i, "title": title, "text": text, "org": "", **extra}


STEALER_A = row("a", "Fresh stealer logs", "Redline stealer logs with cookies and saved passwords from corporate machines")
STEALER_B = row("b", "Stealer logs daily", "Lumma stealer logs, saved passwords and browser cookies, corporate accounts")
PHISH = row("c", "Office365 phishing kit", "Phishing kit with admin panel and anti-bot cloaking")
NEWS = row("d", "Council opens new park", "The park has a playground and a pond")


def test_alerts_that_mean_the_same_are_linked_and_others_are_not():
    links = semantic.similar_links([STEALER_A, STEALER_B, PHISH, NEWS])
    assert [(x["source"], x["target"]) for x in links] == [("a", "b")]
    assert links[0]["score"] >= semantic.MIN_SIMILARITY
    assert "stolen logins" in links[0]["shared"]


def test_a_russian_and_an_english_post_about_the_same_thing_are_linked():
    ru = row("r", "Свежие логи стилера", "Куки и сохраненные пароли сотрудников, корпоративные логины")
    links = semantic.similar_links([STEALER_A, ru, PHISH])
    assert {links[0]["source"], links[0]["target"]} == {"a", "r"}


def test_nothing_to_compare():
    assert semantic.similar_links([]) == []
    assert semantic.similar_links([STEALER_A]) == []
    assert semantic.similar_links([row("a", ""), row("b", "")]) == []


def test_restricted_text_never_appears_as_a_shared_word():
    secret = "zanzibarprotocol quokkaledger"
    a = row("a", "grp: Acme Hospital", f"{secret} ransom", restricted=True)
    b = row("b", "grp: Beta Hospital", f"{secret} ransom", restricted=True)
    for link in semantic.similar_links([a, b], min_similarity=0.1):
        assert not any(w in " ".join(link["shared"]) for w in secret.split())


def test_groups_stay_small_and_each_alert_keeps_few_links():
    rows = [row(str(i), f"Missing authorization vulnerability in plugin {i}", "Unauthenticated attackers exploit the flaw")
            for i in range(60)]
    links = semantic.similar_links(rows)
    degree: dict = {}
    group = {r["id"]: {r["id"]} for r in rows}
    for x in links:
        for end in (x["source"], x["target"]):
            degree[end] = degree.get(end, 0) + 1
        merged = group[x["source"]] | group[x["target"]]
        for member in merged:
            group[member] = merged
    assert links and max(degree.values()) <= semantic.NEIGHBOURS
    assert max(len(g) for g in group.values()) <= semantic.MAX_GROUP
    assert semantic.similar_links(rows) == links  # the same input always gives the same map


def test_graph_endpoint_includes_similar_links_between_alerts(monkeypatch):
    from fastapi.testclient import TestClient

    with TestClient(load_app(monkeypatch).app) as client:
        got = client.get("/api/graph").json()
        ids = {n["id"] for n in got["graph"]["nodes"]}
        assert isinstance(got["similar"], list) and got["similar"]
        assert all(x["source"] in ids and x["target"] in ids and 0 <= x["score"] <= 1 for x in got["similar"])
