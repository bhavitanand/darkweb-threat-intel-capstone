"""Language detection and a small cybercrime glossary translation, with no downloads and no outside service.

The classifier and rules learned English. A post in another language would score low only because the words are
unknown. So: guess the language, and for Russian, Spanish and Chinese replace the security vocabulary with English
before classifying. This is NOT translation of the whole sentence. Words outside the glossary are dropped, so the
output is a list of the security-relevant ideas, good enough to classify and to show a reader the gist. Indicators and
watchlist matches are always searched in the original text.
"""
from __future__ import annotations

import re

NAMES = {"en": "English", "ru": "Russian", "uk": "Ukrainian", "es": "Spanish", "pt": "Portuguese", "fr": "French",
         "de": "German", "zh": "Chinese", "ja": "Japanese", "ko": "Korean", "ar": "Arabic"}
TRANSLATABLE = ("ru", "es", "zh")

_SCRIPTS = {
    "cyrillic": re.compile(r"[Ѐ-ӿ]"),
    "han": re.compile(r"[一-鿿]"),
    "kana": re.compile(r"[぀-ヿ]"),
    "hangul": re.compile(r"[가-힯]"),
    "arabic": re.compile(r"[؀-ۿ]"),
}
_WORD = re.compile(r"[^\W\d_]+")
_STOPWORDS = {
    "en": "the and of to in is for with on from this that are was be have has will your our we by at an or not".split(),
    "es": "el los las del y en que por para con una su sus se al más vendo venta datos contraseñas correos hemos "
          "nuestra serán usuarios empresa red este esta".split(),
    "pt": "o os as do da dos das em que para com uma não mais seus vendo venda dados senhas serão usuários empresa rede".split(),
    "fr": "le les des et est dans pour avec une sur nous vous pas aux données mot passe vente seront entreprise réseau".split(),
    "de": "der die das und ist mit von für auf ein eine nicht wir sie werden zu den im daten passwörter verkaufe".split(),
}


def detect(text: str) -> str:
    """A language code. English is the answer whenever the evidence for anything else is weak, so that a foreign
    organisation name inside an English report does not relabel the whole report."""
    sample = (text or "")[:2000]
    letters = sum(1 for ch in sample if ch.isalpha())
    if not letters:
        return "en"
    counts = {k: len(p.findall(sample)) for k, p in _SCRIPTS.items()}
    if counts["kana"] >= 4 and counts["kana"] + counts["han"] >= 0.2 * letters:
        return "ja"
    if counts["han"] >= 4 and counts["han"] >= 0.2 * letters:
        return "zh"
    if counts["cyrillic"] >= 8 and counts["cyrillic"] >= 0.3 * letters:
        return "uk" if re.search(r"[іїєґ]", sample, re.I) else "ru"
    if counts["hangul"] >= 4 and counts["hangul"] >= 0.2 * letters:
        return "ko"
    if counts["arabic"] >= 8 and counts["arabic"] >= 0.3 * letters:
        return "ar"
    words = [w.lower() for w in _WORD.findall(sample)]
    present = set(words)
    hits = {lang: len(present & set(stop)) for lang, stop in _STOPWORDS.items()}
    best = max((k for k in hits if k != "en"), key=lambda k: hits[k])
    share = sum(1 for w in words if w in _STOPWORDS[best]) / max(len(words), 1)
    return best if hits[best] >= 3 and hits[best] > hits["en"] and share >= 0.15 else "en"


# ---------------- glossary ----------------
# Russian entries are word stems (any ending is accepted); Spanish entries are regular expressions on whole words;
# Chinese entries are plain substrings. Longer phrases come first so they win over their parts.

_RU = [
    (r"баз\w* данных", "database"), (r"нулевого дня", "zero-day"), (r"удаленн\w* выполнени\w* кода", "remote code execution RCE"),
    (r"права администратора домена", "domain admin"), (r"администратор\w* домена", "domain admin"),
    (r"корпоративн\w* сет\w*", "corporate network"), (r"логи стил\w*", "stealer logs"), (r"обход\w* 2fa", "2fa bypass"),
    (r"не детектится", "undetected"), (r"антивирус\w*", "antivirus"), (r"интернет-магазин\w*", "online shop"),
    (r"прода[юмё]\w*|продаж\w*|продает\w*", "selling"), (r"куплю|покуп\w*", "buy"), (r"цен[аы]\b", "price"),
    (r"оплат\w*|плати\w*", "pay"), (r"выкуп\w*", "ransom"), (r"зашифрова\w*|шифрова\w*", "encrypted"),
    (r"скача\w*|украл\w*|украден\w*|похит\w*", "stolen downloaded"), (r"опубликова\w*|опублику\w*|публикац\w*", "published"),
    (r"слив\w*|утечк\w*", "leaked"), (r"жертв\w*", "victim"), (r"данн\w*", "data"), (r"клиент\w*", "customer"),
    (r"пользовател\w*", "users"), (r"сотрудник\w*", "employee"), (r"почт\w*", "emails"), (r"логин\w*", "logins"),
    (r"парол\w*", "passwords"), (r"хеш\w*", "hashes"), (r"телефон\w*", "phone"), (r"куки", "cookies"),
    (r"доступ\w*", "access"), (r"эксплойт\w*", "exploit"), (r"уязвимост\w*", "vulnerability"), (r"сервер\w*", "server"),
    (r"сет[ьи]\w*", "network"), (r"компани\w*", "company"), (r"банк\w*", "bank"), (r"больниц\w*", "hospital"),
    (r"правительств\w*|государствен\w*", "government"), (r"логистическ\w*", "logistics"), (r"фишинг\w*", "phishing"),
    (r"\bкит\b", "kit"), (r"панел\w*", "panel"), (r"стил+ер\w*", "stealer"), (r"троян\w*", "trojan RAT"),
    (r"подписк\w*", "subscription"), (r"карт(?:а|ы|у|е|ой|ам|ами|ах)?(?!\w)", "credit card"), (r"чекер\w*", "checker"), (r"гарант\w*", "escrow"),
    (r"биткоин\w*", "bitcoin BTC"), (r"атакуем|атакую|атакуют", "we will attack"), (r"атак\w*", "attack"), (r"сайт\w*", "sites"),
    (r"присоединяйтесь", "join"), (r"на следующей неделе", "next week"), (r"новая|новый", "new"), (r"свеж\w*", "fresh"),
    (r"через (\d+) (?:дн\w*|день)", r"in \1 days"), (r"гб\b", "GB"), (r"тб\b", "TB"),
    (r"обновлени\w*", "update"), (r"приложени\w*", "application"),
]
_ES = [
    (r"bases? de datos", "database"), (r"d[ií]a cero", "zero-day"), (r"ejecuci[oó]n remota de c[oó]digo", "remote code execution RCE"),
    (r"administrador de dominio", "domain admin"), (r"red corporativa", "corporate network"),
    (r"dep[oó]sito en garant[ií]a", "escrow"), (r"acceso remoto", "remote access"), (r"tarjetas? de cr[eé]dito", "credit card"),
    (r"kit de phishing", "phishing kit"), (r"panel de administraci[oó]n", "admin panel"), (r"logs de stealer", "stealer logs"),
    (r"vendo|vendemos|se vende|en venta|a la venta|venta", "selling"), (r"precio", "price"),
    (r"paguen|pague|paga[nr]?", "pay"), (r"rescate", "ransom"), (r"cifrad[oa]s?|cifrar|encriptad[oa]s?", "encrypted"),
    (r"robad[oa]s?|robar|robamos", "stolen"), (r"publicad[oa]s?|publicaremos|publicar[aá]n?", "published"),
    (r"filtraci[oó]n|filtrad[oa]s?", "leaked"), (r"v[ií]ctimas?", "victim"), (r"datos", "data"), (r"clientes", "customer"),
    (r"usuarios", "users"), (r"empleados", "employee"), (r"correos", "emails"), (r"contrase[nñ]as", "passwords"),
    (r"guardadas", "saved"), (r"acceso", "access"), (r"vulnerabilidad(?:es)?", "vulnerability"), (r"servidor", "server"),
    (r"empresas?", "company"), (r"banco", "bank"), (r"hospital", "hospital"), (r"gobierno", "government"),
    (r"tienda", "shop"), (r"telecomunicaciones", "telecom"), (r"troyano", "trojan RAT"), (r"indetectable", "undetected"),
    (r"licencia de por vida", "lifetime license"), (r"env[ií]o inmediato", "instant delivery"),
    (r"vamos a atacar|atacaremos", "we will attack"), (r"ataque", "attack"), (r"sitios", "sites"), (r"[uú]nanse", "join"),
    (r"pr[oó]xima semana", "next week"), (r"nuev[oa]", "new"), (r"fresc[oa]s?", "fresh"), (r"red", "network"),
    (r"en (\d+) d[ií]as", r"in \1 days"), (r"actualizaci[oó]n", "update"), (r"aplicaci[oó]n", "application"),
]
_ZH = [
    ("客户数据库", "customer database"), ("用户数据库", "users database"), ("数据库", "database"), ("零日漏洞", "zero-day"),
    ("利用代码", "exploit"), ("远程代码执行", "remote code execution RCE"), ("域管理员", "domain admin"), ("内网", "corporate network"),
    ("访问权限", "access"), ("担保交易", "escrow"), ("担保", "escrow"), ("窃密日志", "stealer logs"), ("信用卡", "credit card"),
    ("钓鱼套件", "phishing kit"), ("钓鱼", "phishing"), ("管理面板", "admin panel"), ("双重验证", "2fa"), ("绕过", "bypass"),
    ("远控木马", "remote access trojan RAT"), ("木马", "trojan"), ("免杀", "undetected by antivirus"), ("终身授权", "lifetime license"),
    ("出售", "selling "), ("价格", "price"), ("支付", "pay"), ("赎金", "ransom"), ("加密", "encrypted"), ("窃取", "stolen"),
    ("公开发布", "published"), ("公开", "published"), ("发布", "released"), ("泄露", "leaked"), ("受害者", "victim"),
    ("数据", "data"), ("客户", "customer"), ("用户", "users"), ("员工", "employee"), ("邮箱", "emails"), ("账号", "accounts"),
    ("密码哈希", "password hashes"), ("密码", "passwords"), ("手机号", "phone"), ("保存的", "saved"), ("漏洞", "vulnerability"),
    ("企业", "company"), ("公司", "company"), ("银行", "bank"), ("医院", "hospital"), ("政府", "government"), ("物流", "logistics"),
    ("电商", "online shop"), ("网站", "sites"), ("网络", "network"), ("我们将攻击", "we will attack"), ("攻击", "attack"),
    ("加入", "join"), ("下周", "next week"), ("最新", "fresh"), ("批发", "bulk"), ("更新", "update"), ("应用", "application"),
    ("修复", "fixes"), ("天后", " days later"),
]

# Plain text that survives translation untouched: indicators, names, numbers and Latin-script technical words.
_ASCII_KEEP = re.compile(r"[A-Za-z0-9][A-Za-z0-9@._:/\\+$%#\[\]-]*")
_RU_RE = [(re.compile(rf"(?<!\w)(?:{p})", re.I), en) for p, en in _RU]
_ES_RE = [(re.compile(rf"(?<!\w)(?:{p})(?!\w)", re.I), en) for p, en in _ES]
_MARK = "\x01"


def translate(text: str, lang: str) -> str:
    """English gist of `text` for a translatable language; the text itself otherwise."""
    if lang not in TRANSLATABLE or not text:
        return text or ""
    out = text.replace(_MARK, " ")

    def mark(english: str):
        # Wrap glossary output so the clean-up below can tell it from untranslated source words.
        return lambda m: f" {_MARK}{m.expand(english).strip()}{_MARK} "

    if lang == "zh":
        for src, en in _ZH:
            out = out.replace(src, f" {_MARK}{en.strip()}{_MARK} ")
    else:
        for pattern, en in (_RU_RE if lang == "ru" else _ES_RE):
            # Only replace outside text already translated, so "data" inside "database" is not rewritten again.
            parts = out.split(_MARK)
            for i in range(0, len(parts), 2):
                parts[i] = pattern.sub(mark(en), parts[i])
            out = _MARK.join(parts)

    words: list[str] = []
    for i, part in enumerate(out.split(_MARK)):
        if i % 2:  # glossary output
            words.append(part)
            continue
        for token in part.split():
            for kept in _ASCII_KEEP.findall(token):
                # In Spanish most words are plain ASCII, so keep only what is clearly not an ordinary Spanish word:
                # numbers, addresses, and capitalised names.
                if lang != "es" or kept[0].isupper() or any(c.isdigit() or c in "@._:/$" for c in kept):
                    words.append(kept.rstrip(".:"))
    return " ".join(w for w in words if w)
