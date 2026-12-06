"""
SecureAI Content Analyzer & Intelligent Security Fallback
========================================================
Provides deep, content-specific analysis for SMS and Email messages.
Explains what the submitted message actually means, where such messages are
used in real life, and produces clear explanations for both non-technical
readers and technical security reviewers.
"""

import re
from typing import Dict, List, Tuple
from urllib.parse import urlparse


# Official domains for commonly impersonated brands (used to spot domain spoofing)
BRAND_OFFICIAL_DOMAINS: Dict[str, Tuple[str, ...]] = {
    "BPCL / BharatGas": ("bharatpetroleum.in", "ebharatgas.com", "my.ebharatgas.com"),
    "HPCL / HP Gas": ("hindustanpetroleum.com", "myhpgas.in"),
    "Indane / IOCL": ("iocl.com", "cx.indianoil.in", "indianoil.in"),
    "IBM": ("ibm.com",),
    "Google": ("google.com", "accounts.google.com", "forms.gle", "docs.google.com"),
    "Microsoft": ("microsoft.com", "office.com", "live.com", "outlook.com"),
    "Amazon": ("amazon.com", "amazon.in"),
    "Paytm": ("paytm.com", "paytm.in"),
    "PhonePe": ("phonepe.com",),
    "SBI": ("sbi.co.in", "onlinesbi.sbi"),
    "HDFC Bank": ("hdfcbank.com",),
    "ICICI Bank": ("icicibank.com",),
    "India Post": ("indiapost.gov.in",),
    "USPS": ("usps.com",),
    "FedEx": ("fedex.com",),
    "DHL": ("dhl.com",),
    "Netflix": ("netflix.com",),
    "Apple": ("apple.com", "icloud.com"),
    "PayPal": ("paypal.com",),
}

BRAND_KEYWORDS: Dict[str, Tuple[str, ...]] = {
    "BPCL / BharatGas": ("bpcl", "bharatgas", "bharat gas", "bharat petroleum", "lpg", "subsidy", "gas connection"),
    "HPCL / HP Gas": ("hpcl", "hp gas", "hpgas"),
    "Indane / IOCL": ("indane", "indianoil", "indian oil"),
    "IBM": ("ibm",),
    "Google": ("google",),
    "Microsoft": ("microsoft", "office 365", "microsoft 365", "outlook"),
    "Amazon": ("amazon", "prime membership"),
    "Paytm": ("paytm",),
    "PhonePe": ("phonepe",),
    "SBI": ("sbi", "yono", "state bank"),
    "HDFC Bank": ("hdfc",),
    "ICICI Bank": ("icici",),
    "India Post": ("india post", "indiapost", "speed post"),
    "USPS": ("usps", "postal service"),
    "FedEx": ("fedex",),
    "DHL": ("dhl",),
    "Netflix": ("netflix",),
    "Apple": ("apple", "icloud", "apple id"),
    "PayPal": ("paypal",),
}

SHORTENER_DOMAINS = (
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly", "tiny.cc",
)

OFFICIAL_APP_STORE_DOMAINS = (
    "play.google.com",
    "apps.apple.com",
    "itunes.apple.com",
)


def sanitize_bracketed_urls(text: str) -> str:
    """
    Separates URLs enclosed in braces or brackets so delimiters
    (such as '{' or '}' in '{https://forms.gle/xyz}') are not swallowed as part of the URL path.
    """
    if not text:
        return ""
    cleaned = re.sub(r'[{](https?://)', r'{ \1', text)
    cleaned = re.sub(r'[\[](https?://)', r'[ \1', cleaned)
    cleaned = re.sub(r'[<](https?://)', r'< \1', cleaned)
    cleaned = re.sub(r'(https?://[^\s{}]+)[}]', r'\1 }', cleaned)
    cleaned = re.sub(r'(https?://[^\s\[\]]+)[\]]', r'\1 ]', cleaned)
    cleaned = re.sub(r'(https?://[^\s<>]+)[>]', r'\1 >', cleaned)
    return cleaned


def clean_technical_error(raw_reason: str) -> str:
    """
    Translates raw Python socket/SSL/pool tracebacks into clean, human-readable security notices.
    """
    if not raw_reason:
        return "Unspecified security anomaly"

    r_lower = raw_reason.lower()
    if 'ssl' in r_lower or 'certificate_verify_failed' in r_lower or 'tls verification failed' in r_lower or 'self-signed' in r_lower:
        return "The destination server presented an invalid or self-signed SSL certificate."
    if 'getaddrinfo failed' in r_lower or 'nameresolutionerror' in r_lower or 'failed to resolve' in r_lower:
        return "The destination domain could not be resolved (unreachable host)."
    if 'max retries exceeded' in r_lower or 'connection failed' in r_lower or 'failed to establish a new connection' in r_lower or 'connectionrefused' in r_lower:
        return "Connection to destination host failed or was refused by remote server."
    if 'timeout' in r_lower or 'deadline' in r_lower or 'timed out' in r_lower:
        return "Connection timed out before destination server responded."
    if 'redirect chain exceeded' in r_lower or 'too many redirects' in r_lower:
        return "Destination used excessive redirect hops (evasion tactic)."
    if 'redirect cycle' in r_lower or 'redirect loop' in r_lower:
        return "Redirect loop detected between destinations."
    if 'loopback' in r_lower or 'private ip' in r_lower or 'disallowed destination' in r_lower:
        return "Internal network or loopback address blocked by security policy."

    cleaned = re.sub(r'(?:Deadline)?HTTPS?ConnectionPool\([^)]+\):?\s*', '', raw_reason)
    cleaned = re.sub(r'\(Caused by [^)]+\)', '', cleaned)
    cleaned = re.sub(r'SSLError\([^)]+\)', '', cleaned)
    cleaned = re.sub(r'\[Errno \d+\]\s*', '', cleaned)
    return cleaned.strip() or "Security verification encountered a connection failure"


def clean_link_summary(summary_text: str) -> str:
    """
    Sanitizes full audit summary strings by replacing nested technical socket/SSL
    tracebacks with clean, human-readable security notices.
    """
    if not summary_text:
        return "No links audited."

    start_idx = summary_text.find('(')
    end_idx = summary_text.rfind(')')
    if start_idx != -1 and end_idx != -1 and end_idx > start_idx:
        prefix = summary_text[:start_idx].strip()
        raw_inside = summary_text[start_idx + 1:end_idx].strip()
        if any(tech in raw_inside.lower() for tech in ('deadline', 'connectionpool', 'ssl', 'cert', 'errno', 'socket', 'max retries', 'caused by', 'traceback')):
            cleaned_inside = clean_technical_error(raw_inside)
            return f"{prefix} ({cleaned_inside})."

    if any(tech in summary_text.lower() for tech in ('deadline', 'connectionpool', 'ssl', 'cert', 'errno', 'socket', 'max retries', 'caused by', 'traceback')):
        return clean_technical_error(summary_text)

    return summary_text


def _extract_domains_and_urls(text: str) -> Tuple[List[str], List[str]]:
    """Extracts explicit URLs and bare domain-like paths (e.g. hellobpcl.in/b2c/LPG)."""
    urls = re.findall(r'https?://[^\s<>"\'\}\]]+', text, flags=re.IGNORECASE)
    bare_matches = re.findall(
        r'\b(?:[a-z0-9-]+\.)+(?:com|in|org|net|co|io|top|xyz|info|biz|click|site|online|link|app|gov|edu)(?:/[^\s<>"\'\}\]]*)?',
        text,
        flags=re.IGNORECASE,
    )
    all_refs: List[str] = []
    seen = set()
    for candidate in urls + bare_matches:
        c = candidate.rstrip('.,;:)!?')
        if c.lower() not in seen and '@' not in c:
            seen.add(c.lower())
            all_refs.append(c)

    domains: List[str] = []
    seen_dom = set()
    for ref in all_refs:
        parsed = urlparse(ref if '://' in ref else f'https://{ref}')
        host = (parsed.netloc or '').split('@')[-1].split(':')[0].lower()
        if host and host not in seen_dom:
            seen_dom.add(host)
            domains.append(host)
    return all_refs, domains


def _find_mentioned_brands(text_lower: str) -> List[str]:
    """Identifies organizations or brands referenced in the text."""
    found: List[str] = []
    for brand, kws in BRAND_KEYWORDS.items():
        for kw in kws:
            if re.search(rf'\b{re.escape(kw)}\b', text_lower):
                found.append(brand)
                break
    return found


def _summarize_audit_telemetry(audit_batch) -> Dict[str, object]:
    """Collects factual forensic metadata from audit_batch and page_inspector if available."""
    info: Dict[str, object] = {
        "has_links": False,
        "is_unsafe": False,
        "url_audit_timeout": False,
        "unsafe_reason": "",
        "unsafe_url": "",
        "redirect_hops": 0,
        "page_titles": [],
        "page_flags": [],
        "has_login_or_card_form": False,
    }
    if not audit_batch:
        return info

    info["has_links"] = bool(getattr(audit_batch, "has_links", False))
    info["is_unsafe"] = bool(getattr(audit_batch, "is_unsafe", False))
    info["url_audit_timeout"] = bool(getattr(audit_batch, "url_audit_timeout", False))
    raw_reason = getattr(audit_batch, "first_unsafe_reason", "") or ""
    if raw_reason:
        info["unsafe_reason"] = clean_technical_error(raw_reason)
    info["unsafe_url"] = getattr(audit_batch, "first_unsafe_url", "") or ""

    titles: List[str] = []
    flags: List[str] = []
    max_hops = 0
    for audit in getattr(audit_batch, "url_audits", []) or []:
        hops = len(getattr(audit, "hops", []) or [])
        max_hops = max(max_hops, hops)
        p_insp = getattr(audit, "page_inspection", None)
        if p_insp:
            title = (getattr(p_insp, "page_title", "") or "").strip()
            if title and title.lower() != "untitled page":
                titles.append(title)
            for fl in getattr(p_insp, "red_flags", []) or []:
                flags.append(fl)
            if getattr(p_insp, "has_credential_harvesting", False) or getattr(p_insp, "has_payment_capture", False):
                info["has_login_or_card_form"] = True

    info["redirect_hops"] = max_hops
    info["page_titles"] = titles
    info["page_flags"] = flags
    return info


def _find_matched_phrases(text_lower: str, phrases: Tuple[str, ...]) -> List[str]:
    return [p for p in phrases if p in text_lower]


def _check_brand_domain_mismatch(brands: List[str], domains: List[str], sender_domain: str = "") -> List[str]:
    """Detects when claimed brands do not match the actual link or sender domains."""
    mismatches: List[str] = []
    domains_to_check = list(domains)
    if sender_domain and sender_domain not in domains_to_check:
        domains_to_check.append(sender_domain)

    for brand in brands:
        official = BRAND_OFFICIAL_DOMAINS.get(brand, ())
        if not official or not domains_to_check:
            continue
        for dom in domains_to_check:
            if any(dom == store or dom.endswith(f".{store}") for store in OFFICIAL_APP_STORE_DOMAINS):
                continue
            if not any(dom == off or dom.endswith(f".{off}") for off in official):
                mismatches.append(f"Claims '{brand}' while using '{dom}' (official: {', '.join(official)})")
                break
    return mismatches


def _describe_message_purpose(text: str, is_email: bool = False, is_threat: bool = False) -> str:
    """
    Explains in plain, everyday words what the submitted input text actually means
    and where this type of message is typically used in real life.
    """
    cleaned = " ".join((text or "").split())
    snippet = cleaned if len(cleaned) <= 110 else f"{cleaned[:107].rstrip()}..."
    lower = cleaned.lower()
    medium = "email" if is_email else "SMS text message"

    if any(k in lower for k in ("otp", "one-time password", "verification code", "passcode", "pin is")):
        return (
            f"This {medium} (\"{snippet}\") shares a temporary sign-in or verification code. "
            "Where it is used: Websites, banks, and mobile apps send OTP messages when you log in, reset a password, or approve a payment so only you can confirm the action."
        )
    if any(k in lower for k in ("meeting", "schedule", "reschedule", "calendar", "call at", "zoom", "teams", "agenda", "appointment")):
        return (
            f"This {medium} (\"{snippet}\") talks about scheduling or coordinating a meeting or appointment. "
            "Where it is used: Coworkers, friends, clinics, or service providers send messages like this to agree on a time, share meeting updates, or confirm plans."
        )
    if any(k in lower for k in ("internship", "training", "shortlisted", "job", "interview", "stipend", "resume", "application")):
        return (
            f"This {medium} (\"{snippet}\") talks about a job, training, or internship opportunity. "
            "Where it is used: Companies and colleges send selection notices when someone applies for a role—however, scammers also copy this format to attract students and collect fees or personal details."
        )
    if any(k in lower for k in ("package", "parcel", "delivery", "order", "shipped", "courier", "tracking", "redelivery", "customs")):
        return (
            f"This {medium} (\"{snippet}\") is about shipping, parcel status, or order delivery. "
            "Where it is used: Shopping apps and delivery companies use texts/emails like this to tell buyers when an item will arrive—and scammers imitate them to ask for fake delivery fees."
        )
    if any(k in lower for k in ("invoice", "bill", "payment", "receipt", "credited", "debited", "transaction", "balance", "bank", "upi", "lpg", "subsidy", "kyc")):
        return (
            f"This {medium} (\"{snippet}\") deals with billing, banking, utility updates, or a payment request. "
            "Where it is used: Banks, utility providers, and businesses use similar notices for monthly bills or account alerts, which is why scammers often imitate them to create panic."
        )
    if any(k in lower for k in ("won", "prize", "lottery", "gift card", "cashback", "congratulations", "reward", "free")):
        return (
            f"This {medium} (\"{snippet}\") claims you have won or earned a reward, gift, or prize. "
            "Where it is used: Legitimate promotions only apply to contests you knowingly entered; unsolicited prize announcements are commonly used in scam messages to get clicks."
        )
    if any(k in lower for k in ("hello", "hi ", "hey", "how are you", "good morning", "good evening", "thank", "thanks", "see you", "ok", "okay", "lunch", "dinner", "home")):
        return (
            f"This {medium} (\"{snippet}\") is a friendly greeting, reply, or everyday personal conversation. "
            "Where it is used: Friends, family members, classmates, and coworkers exchange short messages like this for normal day-to-day communication."
        )
    if "?" in cleaned:
        return (
            f"This {medium} (\"{snippet}\") is asking a direct question or checking in with the reader. "
            "Where it is used: People and teams send short question messages during everyday work, personal chats, or customer support follow-ups."
        )

    if is_threat:
        return (
            f"This {medium} (\"{snippet}\") tries to push the reader to click an unverified link or respond quickly. "
            "Where it is used: Scammers imitate real company alerts or urgent notices so people act in a hurry without checking the source."
        )
    return (
        f"This {medium} (\"{snippet}\") appears to be a general update, note, or informational message. "
        "Where it is used: Everyday personal chats, workplace announcements, and routine service notifications follow this simple informational style."
    )


def analyze_email_heuristics(email_text: str, audit_batch=None) -> Tuple[str, str]:
    """
    Performs deep, content-specific security analysis of email text.
    Produces clear explanations for both non-technical and technical readers.
    Returns (classification: 'Phishing' | 'Suspicious' | 'Safe', explanation: str).
    """
    text_lower = email_text.lower()
    red_flags: List[str] = []
    tech_notes: List[str] = []

    urls, domains = _extract_domains_and_urls(email_text)
    brands = _find_mentioned_brands(text_lower)
    sender_match = re.search(r'[\w.+-]+@([\w-]+\.[\w.-]+)', email_text)
    sender_domain = sender_match.group(1).lower() if sender_match else ""
    money_matches = re.findall(r'(?:\$|₹|rs\.?|inr|usd|eur)\s?[\d,]+(?:\.\d+)?|\b\d{3,6}\s?(?:rs|inr|usd)\b', text_lower)
    audit_info = _summarize_audit_telemetry(audit_batch)

    if sender_domain:
        tech_notes.append(f"Sender domain extracted: @{sender_domain}")
    if domains:
        tech_notes.append(f"Embedded link domain(s): {', '.join(domains)}")
    if audit_info["redirect_hops"]:
        tech_notes.append(f"Observed HTTP redirect hops: {audit_info['redirect_hops']}")
    if audit_info["unsafe_reason"]:
        tech_notes.append(f"Link security engine finding: {audit_info['unsafe_reason']}")
    if audit_info["page_titles"]:
        tech_notes.append(f"Destination page title: '{audit_info['page_titles'][0]}'")
    if audit_info["page_flags"]:
        tech_notes.append(f"DOM inspection alerts: {'; '.join(audit_info['page_flags'][:3])}")

    # 1. Job / Internship / Educational Training Offers
    internship_hits = _find_matched_phrases(text_lower, (
        'internship', 'training program', 'shortlisted', 'stipend',
        'placement assistance', 'letter of recommendation', 'referral code',
    ))
    free_form_hits = _find_matched_phrases(text_lower, ('forms.gle', 'docs.google.com/forms', 'typeform', 'jotform'))

    if internship_hits:
        brand_list = ", ".join(brands) if brands else "major companies"
        if sender_domain and brands and not any(
            sender_domain == off or sender_domain.endswith(f".{off}")
            for b in brands for off in BRAND_OFFICIAL_DOMAINS.get(b, ())
        ):
            red_flags.append(
                f"Sender Doesn't Match Company: Claims official selection or programs from {brand_list}, "
                f"but came from an unrelated third-party email domain (@{sender_domain})."
            )
        elif len(brands) >= 2:
            red_flags.append(
                f"Too Many Big Brand Names: Promises certificates from multiple competing companies ({brand_list}) in one unexpected email."
            )
        if 'shortlisted' in internship_hits:
            red_flags.append(
                "Unexpected Selection Claim: Tells you that you were 'shortlisted' even though there is no mention of an official application you submitted."
            )
        if free_form_hits:
            red_flags.append(
                f"Unofficial Sign-Up Form: Collects your details using a public form link ({', '.join(free_form_hits)}) instead of an official company careers website."
            )
        if 'referral code' in internship_hits:
            red_flags.append(
                "Marketing Referral Tracking: Asks you to enter a referral code, which is commonly used to track marketing commissions rather than official company hiring."
            )

    # 2. Brand Spoofing / Domain Mismatch
    mismatches = _check_brand_domain_mismatch(brands, domains, sender_domain=sender_domain)
    if mismatches and not internship_hits:
        red_flags.append("Fake Brand Website / Sender: " + "; ".join(mismatches) + ".")

    # 3. Fake Invoices / Financial & Wire Pressure
    invoice_hits = _find_matched_phrases(text_lower, (
        'invoice', 'overdue', 'billing portal', 'remittance',
        'wire transfer', 'banking details', 'payment due', 'refund',
    ))
    urgency_hits = _find_matched_phrases(text_lower, (
        'urgent', 'immediately', 'end of day', 'within 24 hours',
        'account suspended', 'avoid disruption', 'act now', 'last warning', 'blocked',
    ))
    if invoice_hits:
        amt_note = f" mentioning amounts ({', '.join(money_matches[:2])})" if money_matches else ""
        if urgency_hits:
            red_flags.append(
                f"Urgent Money Pressure: Uses rush words ({', '.join(urgency_hits[:3])}) alongside billing terms ({', '.join(invoice_hits[:3])}){amt_note} to push quick payment before you double-check."
            )
        else:
            red_flags.append(
                f"Unverified Payment Request: Mentions {', '.join(invoice_hits[:3])}{amt_note}; always confirm payment details on a trusted phone number or official portal."
            )

    # 4. Password / Account Verification / KYC
    cred_hits = _find_matched_phrases(text_lower, (
        'verify your account', 'password expired', 'unusual activity',
        'confirm your identity', 'log in to view', 'reset your password',
        'kyc', 'update your pan', 'update your bank', 'otp',
    ))
    if cred_hits:
        red_flags.append(
            f"Asks for Login or Personal Details: Prompts you with '{', '.join(cred_hits[:3])}' so you open a page and type in your password, OTP, or ID."
        )

    # 5. Prize / Lottery / Crypto Scams
    lottery_hits = _find_matched_phrases(text_lower, (
        'congratulations you won', 'claim prize', 'gift card',
        'crypto deposit', 'double your bitcoin', 'lottery', 'unclaimed reward',
    ))
    if lottery_hits:
        red_flags.append(
            f"Fake Prize / Reward Trick: Promises free prizes or money ({', '.join(lottery_hits[:3])}) to get you to click or pay a processing fee."
        )

    # 6. Shorteners or Non-HTTPS links
    shorteners_used = [d for d in domains if any(d == s or d.endswith(f".{s}") for s in SHORTENER_DOMAINS)]
    if shorteners_used:
        red_flags.append(
            f"Hidden Link Address: Uses a short link ({', '.join(shorteners_used)}) that hides the real destination website."
        )
    if any(u.lower().startswith('http://') for u in urls):
        red_flags.append("Unsecured Website Link: Uses 'http://' instead of encrypted 'https://'.")

    # 7. Deep page form / SSL anomalies from audit_batch
    if audit_info["has_login_or_card_form"]:
        red_flags.append("Password or Card Form on Destination Page: The linked webpage contains input boxes asking for login passwords or bank card details.")
    elif audit_info["is_unsafe"] and audit_info["unsafe_reason"]:
        red_flags.append(f"Unsafe Destination Link: The link '{audit_info['unsafe_url']}' failed security checks ({audit_info['unsafe_reason']}).")

    is_high_risk = bool(
        cred_hits
        or (invoice_hits and urgency_hits)
        or lottery_hits
        or audit_info["has_login_or_card_form"]
        or (mismatches and (urgency_hits or any(k in text_lower for k in ('kyc', 'lpg', 'bank', 'suspend', 'blocked', 'verify'))))
    )

    if len(red_flags) >= 2 or is_high_risk:
        classification = "Phishing" if is_high_risk else "Suspicious"
        purpose_line = _describe_message_purpose(email_text, is_email=True, is_threat=True)
        if internship_hits:
            simple_summary = (
                f"This email advertises a {'/'.join(brands[:2]) or 'company'} training or internship offer"
                f"{' using a ' + free_form_hits[0] + ' form' if free_form_hits else ''}, "
                f"but it was NOT sent from an official company website or email{f' (@{sender_domain})' if sender_domain else ''}. "
                "Real tech companies do not select candidates out of nowhere using marketing emails and public Google Forms."
            )
        else:
            focus_topic = ", ".join(brands[:2]) if brands else "an urgent account or payment warning"
            simple_summary = (
                f"This email pretends to be about {focus_topic} and pushes you to click a link or share private information"
                f"{' right away (' + ', '.join(urgency_hits[:2]) + ')' if urgency_hits else ''}. "
                "Scammers use scary warnings and familiar names so people act quickly without checking if the sender is real."
            )

        tech_summary = "; ".join(tech_notes) if tech_notes else "Triggered multi-factor phishing heuristics (urgency, credential/financial prompt, or sender mismatch)."
        flags_block = "\n".join(f"• {f}" for f in red_flags)
        explanation = (
            f"• Threat Assessment: {'Unverified recruitment offer targeting job/internship applicants' if internship_hits else 'High-risk scam / phishing signs found in email content'}.\n"
            f"• Message Meaning & Typical Use: {purpose_line}\n"
            f"• What This Means (Simple Explanation): {simple_summary}\n"
            f"{flags_block}\n"
            f"• Technical Forensic Details: {tech_summary}.\n"
            f"• Recommended Action: Do NOT click links, enter passwords/OTPs, pay fees, or upload ID documents. Visit the organization's official website directly if you want to check."
        )
        return classification, explanation

    if len(red_flags) == 1:
        purpose_line = _describe_message_purpose(email_text, is_email=True, is_threat=True)
        tech_summary = "; ".join(tech_notes) if tech_notes else "Single heuristic or link anomaly observed."
        explanation = (
            "• Threat Assessment: Suspicious — double-check before trusting this email.\n"
            f"• Message Meaning & Typical Use: {purpose_line}\n"
            "• What This Means (Simple Explanation): Most of this email looks normal, but one detail stands out as unusual or risky, so it is safer to verify before clicking anything.\n"
            f"• {red_flags[0]}\n"
            f"• Technical Forensic Details: {tech_summary}.\n"
            "• Recommended Action: Confirm directly with the sender using a phone number or website you already trust."
        )
        return "Suspicious", explanation

    purpose_line = _describe_message_purpose(email_text, is_email=True, is_threat=False)
    if not domains:
        tech_detail = "No external links or suspicious sender mismatches found; text matches standard safe communication."
    else:
        tech_detail = f"Audited destination domain(s): {', '.join(domains)}. " + ("; ".join(tech_notes) if tech_notes else "No malware, login-form trap, or TLS failures flagged.")

    explanation = (
        "• Threat Assessment: Low Risk — Safe / Normal email.\n"
        f"• Message Meaning & Typical Use: {purpose_line}\n"
        "• What This Means (Simple Explanation): This email reads like normal everyday communication. It does not pressure you with fake deadlines, unexpected prize claims, or requests for your password, OTP, or bank card.\n"
        "• Content Analysis: No scam tricks, fake brand links, or suspicious money demands were found in the message text.\n"
        f"• Technical Forensic Details: {tech_detail}\n"
        "• Recommended Action: Looks safe. Still double-check unexpected attachments or login links before entering private details."
    )
    return "Safe", explanation


def analyze_sms_heuristics(sms_text: str, audit_batch=None) -> Tuple[str, str]:
    """
    Performs deep, content-specific security analysis of SMS text.
    Uses plain, everyday wording for non-technical readers alongside concrete technical details.
    Returns (classification: 'Spam' | 'Ham', explanation: str).
    """
    text_lower = sms_text.lower()
    red_flags: List[str] = []
    tech_notes: List[str] = []

    urls, domains = _extract_domains_and_urls(sms_text)
    brands = _find_mentioned_brands(text_lower)
    phones = re.findall(r'(?:\+?\d{1,3}[\s-]?)?\b\d{10}\b', sms_text)
    money_matches = re.findall(r'(?:\$|₹|rs\.?|inr|usd)\s?[\d,]+(?:\.\d+)?', text_lower)
    audit_info = _summarize_audit_telemetry(audit_batch)

    if urls:
        tech_notes.append(f"Extracted URL(s): {', '.join(urls[:3])}")
    elif domains:
        tech_notes.append(f"Detected bare link/domain: {', '.join(domains[:3])}")
    if phones:
        tech_notes.append(f"Callback number(s) in text: {', '.join(phones[:2])}")
    if audit_info["redirect_hops"]:
        tech_notes.append(f"Redirect hops traced: {audit_info['redirect_hops']}")
    if audit_info["unsafe_reason"]:
        tech_notes.append(f"Link security finding: {audit_info['unsafe_reason']}")
    if audit_info["page_titles"]:
        tech_notes.append(f"Landing page title: '{audit_info['page_titles'][0]}'")
    if audit_info["page_flags"]:
        tech_notes.append(f"Page DOM alerts: {'; '.join(audit_info['page_flags'][:2])}")

    # 1. Utility / Gas / LPG / KYC / Telecom / Government Traps
    # Only flag utility/gas mentions when paired with scam pressure/KYC/subsidy triggers or a non-official non-app-store link
    utility_scam_hits = _find_matched_phrases(text_lower, (
        'subsidy', 'power cut', 'disconnect', 'kyc', 'pan card', 'aadhaar', 'deactivated', 'b2c',
    ))
    has_non_store_suspicious_link = any(
        not any(d == store or d.endswith(f".{store}") for store in OFFICIAL_APP_STORE_DOMAINS)
        and not any(d == off or d.endswith(f".{off}") for b in brands for off in BRAND_OFFICIAL_DOMAINS.get(b, ()))
        for d in domains
    )
    is_benign_otp = bool(
        re.search(r'\b(otp|one[- ]time password|verification code)\b', text_lower)
        and not utility_scam_hits
        and not any(k in text_lower for k in ('suspended', 'blocked', 'expire', 'last chance', 'claim your', 'won'))
    )
    utility_hits = utility_scam_hits if not is_benign_otp else []
    if not is_benign_otp and has_non_store_suspicious_link and not utility_hits:
        utility_hits = _find_matched_phrases(text_lower, ('lpg', 'bpcl', 'gas', 'electricity', 'sim'))
    if utility_hits:
        brand_ref = ", ".join(brands) if brands else "a gas, utility, or KYC service"
        red_flags.append(
            f"Fake Service / Utility Alert: Mentions {brand_ref} using words ({', '.join(utility_hits[:4])}), "
            "a common scam text trick used to make people open fake update websites."
        )

    # 2. Brand-vs-Domain Mismatch
    mismatches = _check_brand_domain_mismatch(brands, domains)
    if mismatches:
        red_flags.append("Fake Website Address: " + "; ".join(mismatches) + ".")

    # 3. Package / Delivery Scam Messages
    delivery_hits = _find_matched_phrases(text_lower, (
        'package', 'parcel', 'delivery', 'customs', 'address update',
        'redelivery', 'postal', 'courier', 'shipment', 'warehouse',
    ))
    if delivery_hits:
        red_flags.append(
            f"Fake Delivery Message: Uses delivery words ('{', '.join(delivery_hits[:3])}') to pretend to be a courier company "
            "and trick you into paying a fake fee or typing your card/address details."
        )

    # 4. Financial / Banking Alert Scare Tactics
    banking_hits = _find_matched_phrases(text_lower, (
        'bank', 'blocked', 'suspended', 'transaction', 'debit card',
        'credit card', 'unauthorized', 'account hold', 'upi', 'netbanking',
    ))
    if banking_hits:
        amt_str = f" ({', '.join(money_matches[:2])})" if money_matches else ""
        red_flags.append(
            f"Banking Scare Tactic: Tries to worry you with '{', '.join(banking_hits[:3])}'{amt_str} "
            "so you tap a fake bank link without thinking."
        )

    # 5. Prize / Job / Unexpected Rewards
    reward_hits = _find_matched_phrases(text_lower, (
        'won', 'claim your', 'free gift', 'stipend', 'selected for',
        'earn $', 'earn rs', 'cashback', 'congratulations', 'prize', 'work from home',
    ))
    if reward_hits:
        red_flags.append(
            f"Unexpected Reward / Job Offer: Promises unexpected rewards or jobs ('{', '.join(reward_hits[:3])}') "
            "to get you to click links, share personal details, or pay a registration fee."
        )

    # 6. Urgent Action Demands
    urgency_hits = _find_matched_phrases(text_lower, (
        'immediately', 'urgent', 'within 24 hours', 'click here', 'act now',
        'expire', 'today', 'last chance', 'verify now', 'link below',
    ))
    if urgency_hits:
        red_flags.append(
            f"Rushed / Urgent Call to Action: Uses pressure words ('{', '.join(urgency_hits[:3])}') to hurry you before you verify whether it is real."
        )

    # 7. Link Shorteners / Unsafe Destination / Unofficial Link
    shorteners_used = [d for d in domains if any(d == s or d.endswith(f".{s}") for s in SHORTENER_DOMAINS)]
    if shorteners_used:
        red_flags.append(
            f"Hidden Link Address (URL Shortener): Uses {', '.join(shorteners_used)} to hide the real destination website."
        )
    elif domains and (utility_hits or delivery_hits or banking_hits or reward_hits) and not mismatches:
        red_flags.append(
            f"Unverified Link in Text: Sends you to '{', '.join(domains[:2])}', which should not be trusted from an unexpected SMS."
        )

    if audit_info["is_unsafe"] and audit_info["unsafe_reason"]:
        red_flags.append(
            f"Unsafe Website Link: The website '{audit_info['unsafe_url']}' failed security verification ({audit_info['unsafe_reason']})."
        )

    if red_flags:
        purpose_line = _describe_message_purpose(sms_text, is_email=False, is_threat=True)
        topic_hint = ", ".join(brands[:2]) if brands else ("a service or KYC update" if utility_hits else ("a package delivery" if delivery_hits else "an urgent account or prize alert"))
        link_hint = f" with the link '{domains[0]}'" if domains else ""
        simple_summary = (
            f"This text message looks like a fake scam message pretending to be about {topic_hint}{link_hint}. "
            "Scammers send short messages like this hoping you will tap the link quickly and enter your personal details, OTP, or bank card number on a fake website."
        )
        tech_summary = "; ".join(tech_notes) if tech_notes else "Triggered SMS phishing/spam heuristics (suspicious keywords, brand-domain mismatch, or urgency)."
        flags_block = "\n".join(f"• {flag}" for flag in red_flags)
        explanation = (
            "• Threat Assessment: High Risk — Likely scam or spam text message.\n"
            f"• Message Meaning & Typical Use: {purpose_line}\n"
            f"• What This Means (Simple Explanation): {simple_summary}\n"
            f"{flags_block}\n"
            f"• Technical Forensic Details: {tech_summary}.\n"
            "• Recommended Action: Do NOT tap the link, call numbers written in this SMS, or share OTPs/PINs. Check directly inside the official mobile app or website instead."
        )
        return "Spam", explanation

    purpose_line = _describe_message_purpose(sms_text, is_email=False, is_threat=False)
    if domains:
        tech_detail = f"Audited embedded domain(s): {', '.join(domains)}. " + ("; ".join(tech_notes) if tech_notes else "No active phishing, redirect evasion, or SSL certificate failures detected.")
    else:
        tech_detail = "No external URLs, shorteners, suspicious domains, or spam trigger phrases found in text payload."

    explanation = (
        "• Threat Assessment: Low Risk — Safe / Normal SMS message.\n"
        f"• Message Meaning & Typical Use: {purpose_line}\n"
        "• What This Means (Simple Explanation): This looks like an ordinary text message. It does not use panic/urgency tricks, fake prize claims, or suspicious links trying to steal your information.\n"
        "• Content Analysis: No fake deadlines, bank/KYC scare tactics, delivery fee scams, or requests for your password or OTP appear in this message.\n"
        f"• Technical Forensic Details: {tech_detail}\n"
        "• Recommended Action: Looks safe. Still never share sensitive OTPs or passwords with anyone who asks unexpectedly."
    )
    return "Ham", explanation
