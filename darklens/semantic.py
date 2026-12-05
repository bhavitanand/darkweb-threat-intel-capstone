"""Which alerts talk about the same thing, even when they share no wallet, address or poster.

Each alert becomes a vector (an "embedding") made of two halves:

* words: TF-IDF of its words and word pairs, compressed with latent semantic analysis (truncated SVD) when there are
  enough alerts, so words that tend to appear together count as related;
* concepts: security ideas and victim sectors recognised by a hand-written list, so that "stealer logs",
  "combolist" and "passwords for sale" count as the same idea although they share no word.

The similarity of two alerts is the cosine of their vectors. Non-English posts are glossed into English first, so a
Russian and an English post about the same thing can be linked. This is deliberately light enough for a free host and
needs no model download; it is weaker than a neural sentence embedding, and a link is a hint, not proof.
"""
from __future__ import annotations

import re

import numpy as np
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import ENGLISH_STOP_WORDS, TfidfTransformer, TfidfVectorizer
from sklearn.preprocessing import normalize

from .nlp import language

MIN_SIMILARITY = 0.55
NEIGHBOURS = 3          # an alert keeps at most this many links, which is what stops the map becoming a hairball
MAX_GROUP = 12          # and a chain of look-alikes stops growing here, so one blob cannot swallow the map
LSA_FROM = 40           # below this many alerts, compressing would call everything similar
LSA_DIMENSIONS = 80

# name -> (pattern, is it a victim sector rather than a kind of threat)
_CONCEPTS: dict[str, tuple[str, bool]] = {
    "stolen logins": (r"credential|combo ?list|passwords?|logins?|stealer logs?|cookies|email:pass|hashes", False),
    "database breach": (r"data ?base|data breach|records|\bdump\b|breached|exposed data", False),
    "ransomware or extortion": (r"ransom|extortion|decrypt|leak site|exfiltrat|encrypted|was claimed by", False),
    "access for sale": (r"initial access|\brdp\b|\bvpn\b|citrix|domain admin|foothold|webshell", False),
    "exploit or flaw": (r"exploit|zero[- ]?day|0day|\brce\b|\bcve-\d|vulnerabilit|code execution", False),
    "phishing": (r"phish|scam ?page|credential harvest|2fa bypass|anti-?bot", False),
    "malware": (r"malware|trojan|\brat\b|stealer|botnet|loader|crypter|keylogger|backdoor", False),
    "card fraud": (r"carding|\bcvv|credit card|fullz|cash[- ]?out|payment card", False),
    "attack campaign": (r"ddos|deface|hacktivis|we will attack|operation announced", False),
    "healthcare": (r"hospital|health|clinic|medical|patient|pharma", True),
    "finance": (r"\bbank|financ|insurance|credit union|fintech|payment processor", True),
    "government": (r"government|municipal|council|ministry|public sector|county|city of", True),
    "education": (r"school|universit|college|education|student", True),
    "telecom": (r"telecom|mobile operator|internet provider", True),
    "logistics": (r"logistic|transport|shipping|freight|airline|aviation", True),
    "retail": (r"retail|online shop|e-?commerce|supermarket|consumer services", True),
    "manufacturing": (r"manufactur|factory|industrial|automotive", True),
    "energy": (r"energy|power grid|electric utility|oil and gas|pipeline operator", True),
    "technology": (r"software company|technology|\bsaas\b|cloud provider|it services", True),
}
_CONCEPT_RE = {name: re.compile(p, re.I) for name, (p, _) in _CONCEPTS.items()}
SECTORS = tuple(name for name, (_, sector) in _CONCEPTS.items() if sector)

# Words that appear in many alerts without saying what they are about.
_FILLER = {"demo", "new", "claimed", "data", "company", "com", "example", "www", "http", "https", "price", "selling",
           "sale", "fresh", "sample", "contact", "website", "sector", "said", "says", "using", "used", "2025", "2026"}
_STOP = sorted(ENGLISH_STOP_WORDS | _FILLER)


def concepts(text: str) -> list[str]:
    return [name for name, pattern in _CONCEPT_RE.items() if pattern.search(text or "")]


def sectors(text: str) -> list[str]:
    return [c for c in concepts(text) if c in SECTORS]


def _public_text(row: dict) -> str:
    # A source that forbids re-publishing its text: only the title, poster and organisation may surface as "shared
    # words". `text` is already blank for those rows when they come from the API layer; this keeps it true regardless.
    body = "" if row.get("restricted") else (row.get("text") or "")
    joined = f"{row.get('title') or ''}. {body} {row.get('org') or ''}"[:3000]
    lang = row.get("lang") or language.detect(joined)
    return language.translate(joined, lang) if lang in language.TRANSLATABLE else joined


def embed(texts: list[str]) -> tuple[np.ndarray, list[list[str]], np.ndarray, np.ndarray]:
    """(unit vectors, concepts per text, word TF-IDF matrix, vocabulary)."""
    found = [concepts(t) for t in texts]
    words = TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, stop_words=_STOP, max_features=20000,
                            token_pattern=r"(?u)\b[a-zA-Z][a-zA-Z0-9\-]{2,}\b")
    try:
        tfidf = words.fit_transform(texts)
        vocabulary = words.get_feature_names_out()
    except ValueError:  # every text is empty or only stop words
        tfidf, vocabulary = None, np.array([])
    if tfidf is None:
        dense = np.zeros((len(texts), 1))
    elif len(texts) >= LSA_FROM and tfidf.shape[1] > LSA_DIMENSIONS:
        dense = normalize(TruncatedSVD(n_components=min(LSA_DIMENSIONS, len(texts) - 1), random_state=0).fit_transform(tfidf))
    else:
        dense = tfidf.toarray()
    names = list(_CONCEPTS)
    marks = np.array([[1.0 if n in f else 0.0 for n in names] for f in found])
    # Rare concepts say more than common ones: in a feed full of ransomware claims, sharing "ransomware" means little.
    weighted = TfidfTransformer().fit_transform(marks).toarray()
    # Equal halves, so the cosine of two vectors is the average of the word similarity and the concept similarity.
    vectors = np.hstack([normalize(dense), normalize(weighted)]) * np.sqrt(0.5)
    return vectors, found, tfidf, vocabulary


def similar_links(rows: list[dict], min_similarity: float = MIN_SIMILARITY, neighbours: int = NEIGHBOURS) -> list[dict]:
    """[{source, target, score, shared}] between rows (dicts with id, title, text, org). A pair is linked only when each
    is among the other's closest `neighbours` and there is something nameable in common. Groups formed by these links
    never exceed MAX_GROUP alerts: the strongest links are kept first."""
    if len(rows) < 2:
        return []
    texts = [_public_text(r) for r in rows]
    vectors, found, tfidf, vocabulary = embed(texts)
    sim = vectors @ vectors.T
    np.fill_diagonal(sim, -1.0)
    closest = [set(int(j) for j in np.argsort(-sim[i], kind="stable")[:neighbours] if sim[i, j] >= min_similarity)
               for i in range(len(rows))]
    out = []
    for i in range(len(rows)):
        for j in sorted(closest[i]):
            if j <= i or i not in closest[j]:
                continue
            shared = [c for c in found[i] if c in found[j]]
            terms: list[str] = []
            if tfidf is not None:
                both = tfidf[i].multiply(tfidf[j]).tocoo()
                ranked = [str(vocabulary[k]) for _, k in sorted(zip(both.data, both.col), reverse=True)]
                terms = [t for t in ranked if len(set(t.split())) == len(t.split())][:3]
            if not shared and len(terms) < 2:
                continue
            out.append({"source": rows[i]["id"], "target": rows[j]["id"], "score": round(float(min(sim[i, j], 1.0)), 2),
                        "shared": shared[:3] + [t for t in terms if t not in shared][:3]})
    return _capped(sorted(out, key=lambda x: (-x["score"], x["source"], x["target"])))


def _capped(links: list[dict]) -> list[dict]:
    parent: dict[str, str] = {}
    size: dict[str, int] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        size.setdefault(x, 1)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    kept = []
    for link in links:
        a, b = find(link["source"]), find(link["target"])
        if a != b:
            if size[a] + size[b] > MAX_GROUP:
                continue
            parent[a] = b
            size[b] += size[a]
        kept.append(link)
    return kept
