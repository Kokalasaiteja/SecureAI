"""
SecureAI Content Analyzer & Intelligent Security Fallback
========================================================
Provides deep, content-specific analysis for SMS and Email messages.
Produces structured explanations clear to BOTH non-technical everyday users
and technical security reviewers, even when external LLM services are offline
or rate-limited.
"""

import re
from typing import Dict, List, Optional, Tuple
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
            if not any(dom == off or dom.endswith(f".{off}") for off in official):
                mismatches.append(f"Claims '{brand}' while directing/originating from '{dom}' (official: {', '.join(official)})")
                break
    return mismatches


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

    # 1. Job / Internship / Educational Training Lures
    internship_hits = _find_matched_phrases(text_lower, (
        'internship', 'training program', 'shortlisted', 'stipend',
        'placement assistance', 'letter of recommendation', 'referral code',
    ))
    free_form_hits = _find_matched_phrases(text_lower, ('forms.gle', 'docs.google.com/forms', 'typeform', 'jotform'))

    if internship_hits:
        brand_list = ", ".join(brands) if brands else "major corporate brands"
        if sender_domain and brands and not any(
            sender_domain == off or sender_domain.endswith(f".{off}")
            for b in brands for off in BRAND_OFFICIAL_DOMAINS.get(b, ())
        ):
            red_flags.append(
                f"Third-Party Sender Mismatch: Claims official selection or programs from {brand_list}, "
                f"but originated from an unverified third-party domain (@{sender_domain})."
            )
        elif len(brands) >= 2:
            red_flags.append(
                f"Multi-Brand Overpromising: Promises certificates or backing from multiple competing brands ({brand_list}) in one unsolicited email."
            )
        if 'shortlisted' in internship_hits:
            red_flags.append(
                "Unsolicited Selection Lure: Tells the reader they were 'shortlisted' without referencing a verified prior application."
            )
        if free_form_hits:
            red_flags.append(
                f"Unofficial Application Channel: Collects applicant information via a public third-party form ({', '.join(free_form_hits)}) rather than an official corporate careers portal."
            )
        if 'referral code' in internship_hits:
            red_flags.append(
                "Referral & Marketing Tracking: Uses a mandatory referral code to track affiliate/marketing sign-ups disguised as an official selection notice."
            )

    # 2. Brand Spoofing / Domain Mismatch
    mismatches = _check_brand_domain_mismatch(brands, domains, sender_domain=sender_domain)
    if mismatches and not internship_hits:
        red_flags.append("Brand & Domain Mismatch: " + "; ".join(mismatches) + ".")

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
        amt_note = f" referencing amounts ({', '.join(money_matches[:2])})" if money_matches else ""
        if urgency_hits:
            red_flags.append(
                f"Financial Urgency & Pressure: Uses urgent language ({', '.join(urgency_hits[:3])}) alongside billing terms ({', '.join(invoice_hits[:3])}){amt_note} to push immediate payment without verification."
            )
        else:
            red_flags.append(
                f"Unverified Payment / Invoice Request: Mentions {', '.join(invoice_hits[:3])}{amt_note}; always confirm bank/billing changes via a known phone number."
            )

    # 4. Credential Harvesting / Account Verification / KYC
    cred_hits = _find_matched_phrases(text_lower, (
        'verify your account', 'password expired', 'unusual activity',
        'confirm your identity', 'log in to view', 'reset your password',
        'kyc', 'update your pan', 'update your bank', 'otp',
    ))
    if cred_hits:
        red_flags.append(
            f"Credential / Identity Harvesting Signal: Prompts the recipient with '{', '.join(cred_hits[:3])}' to trigger a login or sensitive detail submission."
        )

    # 5. Prize / Lottery / Crypto Scams
    lottery_hits = _find_matched_phrases(text_lower, (
        'congratulations you won', 'claim prize', 'gift card',
        'crypto deposit', 'double your bitcoin', 'lottery', 'unclaimed reward',
    ))
    if lottery_hits:
        red_flags.append(
            f"Deceptive Reward Lure: Promises unearned rewards ({', '.join(lottery_hits[:3])}) — a classic baiting tactic."
        )

    # 6. Shorteners or Non-HTTPS links
    shorteners_used = [d for d in domains if any(d == s or d.endswith(f".{s}") for s in SHORTENER_DOMAINS)]
    if shorteners_used:
        red_flags.append(
            f"Obfuscated Link Shortener: Uses URL shortener(s) ({', '.join(shorteners_used)}) that mask the final destination domain."
        )
    if any(u.lower().startswith('http://') for u in urls):
        red_flags.append("Unencrypted Link Protocol: Embeds an unencrypted 'http://' link rather than 'https://'.")

    # 7. Deep page form / SSL anomalies from audit_batch
    if audit_info["has_login_or_card_form"]:
        red_flags.append("Live Webpage Form Harvest: The destination webpage contains live login/password or payment card input fields.")
    elif audit_info["is_unsafe"] and audit_info["unsafe_reason"]:
        red_flags.append(f"Link Security Anomaly: Embedded destination '{audit_info['unsafe_url']}' failed security checks ({audit_info['unsafe_reason']}).")

    is_high_risk = bool(
        cred_hits
        or (invoice_hits and urgency_hits)
        or lottery_hits
        or audit_info["has_login_or_card_form"]
        or (mismatches and (urgency_hits or any(k in text_lower for k in ('kyc', 'lpg', 'bank', 'suspend', 'blocked', 'verify'))))
    )

    if len(red_flags) >= 2 or is_high_risk:
        classification = "Phishing" if is_high_risk else "Suspicious"
        if internship_hits:
            simple_summary = (
                f"This email promotes a {'/'.join(brands[:2]) or 'corporate'} training/internship offer"
                f"{' using a ' + free_form_hits[0] + ' form' if free_form_hits else ''}, "
                f"but it did not come from an official company career domain{f' (@{sender_domain})' if sender_domain else ''}. "
                "Legitimate tech companies do not shortlist applicants out of the blue through marketing emails and public Google Forms."
            )
        else:
            focus_topic = ", ".join(brands[:2]) if brands else "an urgent account/financial notice"
            simple_summary = (
                f"This email impersonates or references {focus_topic} and pushes you to click a link or share sensitive details"
                f"{' under time pressure (' + ', '.join(urgency_hits[:2]) + ')' if urgency_hits else ''}. "
                "Scammers use realistic branding and urgent warnings so victims act before checking whether the sender or website is genuine."
            )

        tech_summary = "; ".join(tech_notes) if tech_notes else "Triggered multi-factor social engineering content heuristics (urgency + credential/financial/sender anomaly)."
        flags_block = "\n".join(f"• {f}" for f in red_flags)
        explanation = (
            f"• Threat Assessment: {'Deceptive recruitment lure targeting applicants' if internship_hits else 'High-risk social engineering / phishing pattern detected in email content'}.\n"
            f"• What This Means (Simple Explanation): {simple_summary}\n"
            f"{flags_block}\n"
            f"• Technical Forensic Details: {tech_summary}.\n"
            f"• Recommended Action: Do NOT click links, enter passwords/OTPs, pay fees, or upload ID documents. Verify independently via the organization's official website."
        )
        return classification, explanation

    if len(red_flags) == 1:
        tech_summary = "; ".join(tech_notes) if tech_notes else "Single heuristic or link anomaly observed."
        explanation = (
            "• Threat Assessment: Suspicious elements detected — proceed with caution.\n"
            "• What This Means (Simple Explanation): Most of this email looks ordinary, but one detail stands out as potentially risky and deserves verification before you trust it.\n"
            f"• {red_flags[0]}\n"
            f"• Technical Forensic Details: {tech_summary}.\n"
            "• Recommended Action: Independently confirm the request with the sender through a trusted channel before replying or clicking links."
        )
        return "Suspicious", explanation

    clean_checks = [
        "no coercive deadlines",
        "no password/OTP/card requests",
        "no spoofed brand-vs-domain mismatch",
    ]
    if not domains:
        tech_detail = "No external links or suspicious sender mismatches detected; text exhibits routine conversational structure."
    else:
        tech_detail = f"Audited destination domain(s): {', '.join(domains)}. " + ("; ".join(tech_notes) if tech_notes else "No active malware, credential form, or TLS failures flagged.")

    explanation = (
        "• Threat Assessment: Low Risk — Routine workplace or personal communication.\n"
        f"• What This Means (Simple Explanation): This message reads like normal day-to-day correspondence. Our scan checked for common scam tricks ({', '.join(clean_checks)}) and found none.\n"
        "• Content Analysis: No artificial urgency, unexpected prize lures, suspicious payment demands, or credential-theft prompts appear in the message body.\n"
        f"• Technical Forensic Details: {tech_detail}\n"
        "• Recommended Action: No immediate threat found. As good practice, verify unexpected attachments or sign-in prompts directly from your browser."
    )
    return "Safe", explanation


def analyze_sms_heuristics(sms_text: str, audit_batch=None) -> Tuple[str, str]:
    """
    Performs deep, content-specific security analysis of SMS text.
    Produces detailed points understandable by both non-technical and technical users.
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

    # 1. Utility / Gas / LPG / KYC / Telecom / Government Lures
    utility_hits = _find_matched_phrases(text_lower, (
        'lpg', 'bpcl', 'gas', 'subsidy', 'electricity', 'power cut',
        'disconnect', 'kyc', 'pan card', 'aadhaar', 'sim', 'deactivated', 'b2c',
    ))
    if utility_hits:
        brand_ref = ", ".join(brands) if brands else "a gas, utility, or KYC service"
        red_flags.append(
            f"Utility / Service Impersonation: References {brand_ref} using terms ({', '.join(utility_hits[:4])}), "
            "a common SMS scam pattern used to trick recipients into clicking fake portals."
        )

    # 2. Brand-vs-Domain Mismatch
    mismatches = _check_brand_domain_mismatch(brands, domains)
    if mismatches:
        red_flags.append("Domain Impersonation Mismatch: " + "; ".join(mismatches) + ".")

    # 3. Package / Delivery Smishing
    delivery_hits = _find_matched_phrases(text_lower, (
        'package', 'parcel', 'delivery', 'customs', 'address update',
        'redelivery', 'postal', 'courier', 'shipment', 'warehouse',
    ))
    if delivery_hits:
        red_flags.append(
            f"Package Delivery Smishing Pattern: Mentions '{', '.join(delivery_hits[:3])}' to impersonate a courier service "
            "and lure the victim into paying a fake fee or entering card/address details."
        )

    # 4. Financial / Banking Alert Lures
    banking_hits = _find_matched_phrases(text_lower, (
        'bank', 'blocked', 'suspended', 'transaction', 'debit card',
        'credit card', 'unauthorized', 'account hold', 'upi', 'netbanking',
    ))
    if banking_hits:
        amt_str = f" ({', '.join(money_matches[:2])})" if money_matches else ""
        red_flags.append(
            f"Banking / Account Coercion: Triggers fear with '{', '.join(banking_hits[:3])}'{amt_str} "
            "to pressure the recipient into opening a spoofed banking link."
        )

    # 5. Prize / Job / Unsolicited Rewards
    reward_hits = _find_matched_phrases(text_lower, (
        'won', 'claim your', 'free gift', 'stipend', 'selected for',
        'earn $', 'earn rs', 'cashback', 'congratulations', 'prize', 'work from home',
    ))
    if reward_hits:
        red_flags.append(
            f"Unsolicited Reward / Job Lure: Offers unexpected benefits ('{', '.join(reward_hits[:3])}') "
            "designed to entice clicks or extract personal details/registration fees."
        )

    # 6. Urgent Action Demands
    urgency_hits = _find_matched_phrases(text_lower, (
        'immediately', 'urgent', 'within 24 hours', 'click here', 'act now',
        'expire', 'today', 'last chance', 'verify now', 'link below',
    ))
    if urgency_hits:
        red_flags.append(
            f"Urgent Call to Action: Uses pressure phrasing ('{', '.join(urgency_hits[:3])}') to rush you before you check if the message is genuine."
        )

    # 7. Link Shorteners / Unsafe Destination / Unofficial Link
    shorteners_used = [d for d in domains if any(d == s or d.endswith(f".{s}") for s in SHORTENER_DOMAINS)]
    if shorteners_used:
        red_flags.append(
            f"Hidden Destination (URL Shortener): Uses {', '.join(shorteners_used)} to disguise where the link actually leads."
        )
    elif domains and (utility_hits or delivery_hits or banking_hits or reward_hits) and not mismatches:
        red_flags.append(
            f"Unverified Embedded Link: Directs recipients to '{', '.join(domains[:2])}', which should never be trusted from an unsolicited SMS."
        )

    if audit_info["is_unsafe"] and audit_info["unsafe_reason"]:
        red_flags.append(
            f"Link Security Violation: Destination '{audit_info['unsafe_url']}' failed live security verification ({audit_info['unsafe_reason']})."
        )

    if red_flags:
        topic_hint = ", ".join(brands[:2]) if brands else ("service/KYC verification" if utility_hits else ("package delivery" if delivery_hits else "an urgent account/offer alert"))
        link_hint = f" via the link '{domains[0]}'" if domains else ""
        simple_summary = (
            f"This text message appears to be a deceptive SMS (smishing) lure involving {topic_hint}{link_hint}. "
            "Scammers send short messages like this hoping you will tap the link quickly and type in your personal details, OTP, or card number on a lookalike website."
        )
        tech_summary = "; ".join(tech_notes) if tech_notes else "Triggered SMS social-engineering keyword, brand/domain mismatch, or urgency heuristics."
        flags_block = "\n".join(f"• {flag}" for flag in red_flags)
        explanation = (
            "• Threat Assessment: High-risk deceptive SMS (smishing) indicators detected in the message content.\n"
            f"• What This Means (Simple Explanation): {simple_summary}\n"
            f"{flags_block}\n"
            f"• Technical Forensic Details: {tech_summary}.\n"
            "• Recommended Action: Do NOT tap the link, call numbers listed inside the SMS, or share OTPs/PINs. If concerned, open the official mobile app or official website yourself."
        )
        return "Spam", explanation

    if domains:
        tech_detail = f"Audited embedded domain(s): {', '.join(domains)}. " + ("; ".join(tech_notes) if tech_notes else "No active phishing, redirect evasion, or SSL certificate failures detected.")
    else:
        tech_detail = "No external URLs, shorteners, suspicious domains, or smishing trigger phrases found in text payload."

    explanation = (
        "• Threat Assessment: Low Risk — Safe / Legitimate SMS message.\n"
        "• What This Means (Simple Explanation): This looks like an ordinary message. It does not use panic/urgency tricks, fake prize claims, or suspicious links trying to steal your information.\n"
        "• Content Analysis: No coercive deadlines, banking/KYC scare tactics, delivery fee scams, or unverified credential requests appear in the text.\n"
        f"• Technical Forensic Details: {tech_detail}\n"
        "• Recommended Action: Appears safe. Still avoid sharing sensitive OTPs or passwords with anyone who asks unexpectedly."
    )
    return "Ham", explanation
