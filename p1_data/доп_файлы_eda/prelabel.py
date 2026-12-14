"""Модуль предварительного определения темы сообщения.

Содержит набор правил на основе ключевых слов для приблизительного
определения intent и sub-intent.

Предварительные метки используются при исследовательском анализе данных
и формировании сбалансированной выборки. Они не являются обучающей
разметкой и не заменяют метки, полученные от модели или разметчиков.

Правила соответствуют таксономии v1. При обработке сообщения выбирается
первое подходящее правило, поэтому более конкретные выражения расположены
раньше общих.

По результатам ручной проверки правила находят тему примерно для 91%
первых клиентских реплик. Среди найденных тем intent определяется
правильно примерно в 84% случаев.
"""
from __future__ import annotations

import re

RULES: list[tuple[str, str, str]] = [
    # lost_stolen / security_fraud - потеря, кража и проблемы безопасности.
    # Критические случаи проверяются первыми.
    ("lost_stolen", "block_sim", r"\b(stolen|lost (my )?(phone|device|sim)|report (a |my )?(lost|stolen)|phone (was|got) stolen|lost or stolen)\b"),
    ("security_fraud", "spam_scam", r"\b(spam|scam\w*|phishing|robocall|telemarketer|suspicious (call|text|message|email|link)s?|unwanted (call|text)s?)\b"),
    ("security_fraud", "account_compromised", r"\b(hack(ed|er|ers|ing)?|compromised|unauthori[sz]ed (access|use|activity|login|purchase)s?|identity theft|fraud(ulent)?|suspicious activity|strange activity)\b"),
    ("security_fraud", "privacy_concern", r"\b(privacy|personal (information|data) (is|being|safe)|eavesdrop\w*|malware|virus|spyware|data breach|being tracked)\b"),

    # sim_esim - активация и замена SIM/eSIM.
    # В taxonomy v1 PUK относится к замене, а перенос eSIM к активации.
    # В исходном корпусе такие примеры практически отсутствуют.
    ("sim_esim", "activation", r"\b(e-?sim|activate (my |a |the )?(new )?(sim|line)|sim (card )?activation|activat\w+ (my |a )?(new )?sim)\b"),
    ("sim_esim", "replacement", r"\b(puk|sim (is |card is )?(locked|blocked)|replace(ment)? sim|new sim|sim (card )?(replacement|damaged|broken|not (detected|recognized|working))|no sim|invalid sim)\b"),

    # roaming - подключение роуминга, проблемы в поездках и начисления.
    ("roaming", "roaming_charges", r"\b(roaming (charge|fee|bill|cost|rate)s?|charged (for|with) roaming|international (data )?(charge|usage)s? on my bill)\b"),
    ("roaming", "roaming_not_working", r"\b(roaming (is )?not working|(data|phone) (isn't|is not|not) working (abroad|overseas|while traveling)|abroad.{0,40}(can't|cannot|not working|no service))"),
    ("roaming", "activate_roaming", r"\b(roaming|travel(l?ing)? (abroad|overseas|to)|trip (abroad|to)|going abroad|international (data|travel|bundle|pack|sim|passport)|global (data|sim|travel)|data passport)"),

    # payment - настройка платежей и ошибки оплаты.
    ("payment", "payment_setup", r"\b(auto-?pay|automatic (bill )?payments?|automated bill pay|recurring payment|paperless billing)\b"),
    ("payment", "payment_setup", r"\b(top[- ]?up|recharge|refill|add (money|credit|funds)|prepaid balance)\b"),
    ("payment", "payment_failed", r"\b(payment (failed|declined|didn't go through|not going through|error|issue|problem)s?|(card|payment) (was |got )?declined|pay my bill|make a payment|online payments?|payment (method|option)s?)\b"),

    # billing - счета, возвраты и неожиданные начисления.
    ("billing", "refund", r"\b(refund|reimburse\w*|credit (back|to my account)|bill credits?|service credits?)\b"),
    ("billing", "unexpected_charge", r"\b(overcharg\w*|unexpected(ly)? (high )?(charge|fee|bill)s?|extra (charge|fee)s?|(charge|fee)s? (i|that i) (didn't|did not|don't)|charged (for|twice|me)|unauthori[sz]ed charges?|higher than (usual|normal|expected)|bill (is|was) (too )?high|hidden fees?)\b"),
    ("billing", "bill_explanation", r"\b(bill|billing|invoice|statement|charges on my|balance)\b"),

    # account - доступ к аккаунту, отмена услуги и управление данными.
    # Запросы на перенос номера встречаются редко.
    # В taxonomy v1 они относятся к управлению аккаунтом или отмене услуги.
    ("account", "account_management", r"\b(cancel(l?ing|l?ation)? (my |the )?(service|account|plan|line|contract|subscription)|terminate|close my account|switch(ing)? (to )?(another|a different) (provider|carrier)|leave union mobile|port(ing)? (my )?number)\b"),
    ("account", "access_pin", r"\b(two-factor|2fa|(mobile )?authentication|log ?in|sign ?in|(forg[oe]t\w*|reset\w*|chang\w*|lost|recover\w*) (my )?(account )?(pin|password)|(pin|password) (is |was )?(incorrect|wrong|invalid|not working)|(incorrect|wrong|invalid) (pin|password)|locked out|access (to )?my account|online account|self-service portal|username)\b"),
    ("account", "account_management", r"\b(transfer (of )?ownership|account holder|authori[sz]ed user|add (a )?(user|line)|remove (a )?(user|line)|business account)\b"),
    ("account", "account_management", r"\b(update (my )?(address|email|name|contact|personal)|change (my )?(address|email|name|contact)|personal (details|information|data))\b"),

    # network_coverage / call_quality / mobile_data / messaging
    # Проблемы сети, звонков, мобильного интернета и сообщений.
    ("network_coverage", "outage", r"\b(outage|network (is )?down|service (is )?down|network issue|network problem)s?\b"),
    ("network_coverage", "no_signal", r"\b(no (signal|service|bars|reception|coverage)|can't get (any )?(signal|service|reception))\b"),
    ("network_coverage", "weak_signal_area", r"\b(signal|coverage|reception|bars|dead zone|tower)\b"),
    ("call_quality", "dropped_calls", r"\b(dropp(ed|ing) calls?|calls? (keep |keeps )?(dropping|getting dropped|cutting out|disconnect\w*)|call drops)\b"),
    ("call_quality", "poor_audio", r"\b(echo|static|choppy|can't hear|cannot hear|audio (quality|issue)|voice (quality|is breaking)|call quality|muffled)\b"),
    ("call_quality", "cannot_call", r"\b(can't (make|receive) (any )?calls?|cannot (make|receive) calls?|unable to (make|receive) calls?|calls? (won't|don't|do not) go through|not able to (make|receive) calls?)\b"),
    ("messaging", "sms_not_sent", r"\b(mms|picture messag\w*|group (text|message)s?|send(ing)? (a )?(photo|picture|video)s? (via|by|through) text)"),
    ("messaging", "sms_not_received", r"\b(not (receiving|getting) (any )?(texts?|messages|sms)|don't receive (texts?|messages))\b"),
    ("messaging", "sms_not_sent", r"\b(can't send (texts?|messages|sms)|texts? (won't|don't|aren't) (send|go through)|sms|text messag(e|es|ing)|messaging)\b"),
    ("device_support", "hotspot", r"\b(hot ?spot|tethering)\b"),
    ("mobile_data", "data_limit", r"\b(data (limit|cap|usage|allowance|rollover)|go(ing)? over my (data )?limit|exceed(ed)? my (data )?limit|out of data|throttl\w*|data overage)\b"),
    ("mobile_data", "no_internet", r"\b(apn|access point name)\b"),
    ("mobile_data", "slow_speed", r"\b((data|internet|connection|download|browsing) (speed|is (really |very |super )?slow)|slow (data|internet|speed|connection)|speeds?\b.{0,30}slow|buffer\w*)"),
    ("mobile_data", "no_internet", r"\b(no (internet|data)|data (isn't|is not|not) working|can't (connect|get) (to )?(the )?internet|internet (isn't|is not|not) working|data connection|mobile data|mobile broadband|home internet|network access|low-latency|lte|4g|5g)\b"),

    # equipment / digital_services / security_fraud
    # Дополнительные темы, обнаруженные при анализе корпуса.
    ("equipment", "insurance_claim", r"\b(insurance|protection plan|file a claim|insurance claim|claim)\b"),
    ("equipment", "repair_warranty", r"\b(repair\w*|warranty|cracked|broken screen|screen (is )?(broken|cracked)|damaged|technician|defective)\b"),
    ("equipment", "trade_in_return", r"\b(trad(e|ing)[- ]?in|recycl\w*|return (policy|process|it|the|my)|exchange (it|my|the)|refurbish\w*)\b"),
    ("equipment", "accessories", r"\b(accessor(y|ies)|cases?|chargers?|power banks?|cables?|adapters?|screen protectors?|headphones|earbuds|speakers?|mounts?|holders?|stands?|grips?|cooling pads?|smartwatch\w*|fitness trackers?|wearables?|vr headsets?|ar glasses|projectors?|controllers?)\b"),
    ("equipment", "purchase_upgrade", r"\b(upgrade (my )?(phone|device|handset)|new (phone|device|smartphone)|buy (a )?(new )?(phone|device)|purchas\w*|orders?|financ(e|ing) (a|my) (phone|device)|device (upgrade|procurement)|eligible for (an )?upgrade)\b"),
    ("digital_services", "security_services", r"\b(vpn|virtual ?pn|antivirus|identity protection|parental controls?|content filter\w*|cyber ?(security|insurance)|security (app|software|service|plan)s?)\b"),
    ("digital_services", "streaming_tv", r"\b(stream\w*|tv|channels?|music|videos?|movies?|netflix|hulu|spotify|dvr|entertainment|sports package|gaming|games?)\b"),
    ("digital_services", "cloud_storage", r"\b(cloud|backup|back up|restore|file sharing|storage|sync\w*)\b"),
    ("digital_services", "iot_smart_home", r"\b(iot|smart (home|thermostat|speaker|light|device|lock)s?|thermostat|security camera|home automation|connected car|tracker)\b"),
    ("digital_services", "mobile_payments", r"\b(mobile (wallet|payment)s?|contactless|qr code|p2p|biometric payments?|nfc|gift cards?|digital wallet|apple pay|google pay)\b"),
    ("digital_services", "apps_issue", r"\b(app|apps|application|social media|email|calendar|navigation|gps|location|geofenc\w*|translation|note-taking|virtual assistant)\b"),

    # device_support - настройки устройства и функции звонков.
    # Общие правила проверяются после более конкретных.
    ("device_support", "call_features", r"\b(voice ?mail)\b"),
    ("device_support", "call_features", r"\b(call (forwarding|waiting|recording|blocking|conferencing)|caller id|conference call|wi-?fi calling|block (a )?number)\b"),
    ("device_support", "settings", r"\b(set ?up (my |a |the )?new (phone|device)|setting up (my |a )?new|transfer (my )?(data|contacts) to (my |a |the )?new)\b"),
    ("device_support", "settings", r"\b(wi-?fi|bluetooth|settings?|software updates?|battery|camera|screen|freez\w*|crash\w*|restart\w*|keeps? (turning|shutting) off|overheat\w*)\b"),

    # plan_change - изменение тарифа, дополнительные услуги и информация.
    # Общие упоминания тарифов проверяются после остальных тем.
    ("plan_change", "switch_plan", r"\b(upgrade (my |the )?plan|more data|bigger plan|unlimited plan|higher (tier|plan))\b"),
    ("plan_change", "switch_plan", r"\b(downgrade|cheaper plan|lower (my )?(bill|plan|cost)|smaller plan|reduce my plan)\b"),
    ("plan_change", "add_on", r"\b(add[- ]?ons?|international calling|add (international|a feature|features)|bundles?|packages?)\b"),
    ("plan_change", "plan_info", r"\b(plans?|promotions?|discounts?|deals?|offers?|rates?|pricing|loyalty|rewards?|contract|terms and conditions)\b"),

    # other - благодарности, приветствия и сообщения без проблемы.
    ("other", "thanks", r"^\W*(thanks?|thank you|great|perfect|awesome|ok(ay)?|alright|got it)\b.{0,60}$"),
    ("other", "off_topic", r"^\W*(hi|hello|hey|good (morning|afternoon|evening))\b[^.?!]{0,30}[.?!]?\W*$"),
]


# Компилируем регулярные выражения один раз при загрузке модуля.
_COMPILED = [
    (intent, sub_intent, re.compile(pattern, re.I))
    for intent, sub_intent, pattern in RULES
]


def prelabel(text: str) -> tuple[str, str] | None:
    """Вернуть intent и sub-intent по первому совпавшему правилу.

    Если подходящее правило не найдено, вернуть None.
    """
    for intent, sub, rx in _COMPILED:
        if rx.search(text):
            return intent, sub

    return None


def prelabel_intent(
    text: str,
    default: str = "unknown",
) -> str:
    """Вернуть intent или значение default, если совпадение не найдено."""
    hit = prelabel(text)
    return hit[0] if hit else default