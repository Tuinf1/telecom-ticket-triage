"""Модуль предварительной обработки текста.

Содержит функции для маскирования персональных данных, нормализации
текста и определения информативных клиентских реплик.

Функции не изменяют внешнее состояние и подходят для обработки
всего корпуса на обычном процессоре.
"""

from __future__ import annotations

import re

from .prelabel import prelabel


# Шаблоны для маскирования персональных данных.
_PII_PATTERNS: list[tuple[str, re.Pattern]] = [
    (
        "<EMAIL>",
        re.compile(
            r"\[?[\w.+-]+@[\w-]+\.[\w.]+\]?"
            r"(\(mailto:[^)]*\))?"
        ),
    ),
    (
        "<CARD>",
        re.compile(
            r"\b(?:[\dXx*]{4}[- ]){3}\d{4}\b"
        ),
    ),
    (
        "<SSN>",
        re.compile(
            r"\b\d{3}-\d{2}-\d{4}\b"
        ),
    ),
    (
        "<PHONE>",
        re.compile(
            r"\b\d{3}-\d{3,4}-\d{4}(?:-\d{4})?\b"
        ),
    ),
    (
        "<PHONE>",
        re.compile(
            r"(?<![\w-])(?:\+?1[ .-]?)?"
            r"(?:\(\d{3}\)\s?|\d{3}[ .-])?"
            r"\d{3}[.-]\d{4}\b"
        ),
    ),
]

# Маскирует PIN, пароль и проверочный код.
_PIN_RX = re.compile(
    r"(?P<kw>\b(?:pin|passcode|pass code|password|"
    r"security code|verification code|code|cvv|ending in|"
    r"last (?:four|4) digits(?: of [\w ]{1,30}?)?)"
    r"\b[^\d.?!]{0,25}?)(?P<num>#?\d{3,8})\b",
    re.I,
)

# Маскирует номера счетов, заказов и другие идентификаторы.
_ID_RX = re.compile(
    r"(?<![\w$,])(?<!\d\.)#?(?:\d[ -]?){6,}\d\b"
    r"|#\d{4,}\b"
    r"|\b[A-Za-z]{1,4}\d{5,}\b"
    r"|\bX{4,}\d*\b"
    r"|\*{4,}"
)

# Маскирует имя.
_NAME_RX = re.compile(
    r"\b(?P<kw>(?i:my (?:full )?name is|this is|name's)) "
    r"(?P<name>[A-Z][a-z]+(?: [A-Z][a-z]+)?)"
)

# Маскирует почтовый адрес.
_ADDRESS_RX = re.compile(
    r"\b\d{1,5} [A-Z][a-z]+(?: [A-Z][a-z]+)? "
    r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|"
    r"Lane|Ln|Drive|Dr|Way|Court|Ct)\b\.?"
    r"(?:,? (?:Apt|Apartment|Suite|Unit) ?\w+)?"
)

# Маскирует PIN в коротких ответах вида it's 1234.
_BARE_PIN_RX = re.compile(
    r"\b(?P<pre>(?:it's|it is|its)\s+)"
    r"(?P<num>\d{4,6})\b(?=\W*$|[.,!?])",
    re.I,
)


def mask_pii(text: str) -> str:
    """Заменить персональные данные специальными маркерами."""
    if not text:
        return text

    for token, regex in _PII_PATTERNS:
        text = regex.sub(token, text)

    text = _PIN_RX.sub(
        lambda match: match.group("kw") + "<PIN>",
        text,
    )
    text = _BARE_PIN_RX.sub(
        lambda match: match.group("pre") + "<PIN>",
        text,
    )
    text = _ADDRESS_RX.sub("<ADDRESS>", text)
    text = _ID_RX.sub("<ID>", text)
    text = _NAME_RX.sub(
        lambda match: match.group("kw") + " <NAME>",
        text,
    )

    return text


# Шаблон повторяющихся пробелов и переносов строк.
_WS_RX = re.compile(r"\s+")


def normalize_text(text: str) -> str:
    """Нормализовать кавычки, пробелы и переносы строк."""
    if not text:
        return ""

    text = (
        text.replace("’", "'")
        .replace("‘", "'")
        .replace("“", '"')
        .replace("”", '"')
    )

    return _WS_RX.sub(" ", text).strip()


def preprocess(text: str) -> str:
    """Нормализовать текст и замаскировать персональные данные."""
    return mask_pii(normalize_text(text))


# Распознаёт приветствия, благодарности и завершение разговора.
_COURTESY_RX = re.compile(
    r"^\W*(?:\(\w+\)\s*)?(?:no,? )?"
    r"(?:that'?s (?:all|it|everything)|nope|thanks?|thank you|"
    r"bye|goodbye|have a (?:good|great|nice)|you too|hi|hello|"
    r"hey|good (?:morning|afternoon|evening)|great|perfect|"
    r"awesome|wonderful|excellent|i appreciate|that was the only)\b",
    re.I,
)

# Распознаёт сообщения с идентификационными данными.
_IDENT_RX = re.compile(
    r"\b(?:my (?:account |phone |full |billing |identification |"
    r"id |policy |order |serial )?"
    r"(?:pin|number|name|address|email|password|username|"
    r"date of birth|dob|zip)|it's <(?:PIN|ID|PHONE)>|"
    r"<(?:PIN|ID|PHONE|NAME|EMAIL|ADDRESS|SSN|CARD)>|"
    r"\(provides [^)]*\)|\(gives [^)]*\)|"
    r"\[insert [^\]]*\]|last (?:four|4) digits|"
    r"security question)",
    re.I,
)

# Распознаёт короткие подтверждения и служебные ответы.
_FILLER_RX = re.compile(
    r"^\W*(?:\(\w+[^)]*\)\s*|\*\w+[^*]*\*\s*)*"
    r"(?:yes|yeah|yep|no|nope|okay|ok|sure|alright|all right|"
    r"fine|hmm+|uh+|um+|oh|got it|i see|"
    r"that (?:sounds|would be)|please|go ahead|"
    r"i'?ll (?:try|give|do|check)|let me|i understand|"
    r"i(?:'ve| have) (?:tried|done|checked)|"
    r"i(?:'m| am) (?:ready|here)|done|right|exactly|correct|"
    r"that'?s (?:right|correct|fine))\b",
    re.I,
)

# Распознаёт реплики с описанием действия или эмоции.
_STAGE_ONLY_RX = re.compile(
    r"^\W*(?:\([^)]*\)|\*[^*]*\*)\W*$"
)


def turn_category(
    text: str,
    min_chars: int = 15,
    min_words: int = 4,
    max_chars: int = 1200,
) -> str:
    """Определить категорию клиентской реплики."""
    text = text.strip()
    words = text.split()

    if _STAGE_ONLY_RX.match(text):
        return "stage_direction"

    if len(text) > max_chars:
        return "too_long"

    hit = prelabel(text)
    topical = hit is not None and hit[0] != "other"
    number_of_words = len(words)

    if (
        _COURTESY_RX.match(text)
        and not topical
        and number_of_words <= 15
    ):
        return "courtesy"

    if len(text) < min_chars or number_of_words < min_words:
        return (
            "courtesy"
            if _COURTESY_RX.match(text)
            else "too_short"
        )

    if (
        _IDENT_RX.search(text)
        and not topical
        and number_of_words <= 25
    ):
        return "identification"

    if (
        _FILLER_RX.match(text)
        and not topical
        and number_of_words <= 12
    ):
        return "filler"

    if not topical and number_of_words < 8:
        return "filler"

    return "informative"


def is_informative(text: str, **kwargs) -> bool:
    """Проверить, является ли реплика информативной."""
    return turn_category(text, **kwargs) == "informative"