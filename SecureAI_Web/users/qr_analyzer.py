"""
SecureAI Robust QR Code Decoding & Security Analysis Engine
===========================================================
Multi-stage deterministic QR decoder (zxing-cpp + OpenCV + Pillow preprocessing)
designed to handle stylized payment QRs (Paytm, PhonePe, Google Pay UPI),
dark-mode/inverted screenshots, center logos, tightly cropped borders, and
camera photos without OOM on Render free-tier instances.

Also provides resilient URL / UPI / payload classification with deterministic
threat-engine and heuristic fallbacks so transient LLM errors never surface
as HTTP 400/404 failures.
"""

from io import BytesIO
import logging
from typing import Callable, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

import cv2
import numpy as np
from PIL import Image, ImageOps

logger = logging.getLogger(__name__)


def _load_bgr_from_bytes(raw_bytes: bytes, max_dimension: int = 2048) -> Optional[np.ndarray]:
    """Loads image bytes safely with EXIF rotation correction and white alpha compositing."""
    if not raw_bytes:
        return None

    try:
        with Image.open(BytesIO(raw_bytes)) as pil_img:
            pil_img = ImageOps.exif_transpose(pil_img)

            # Flatten transparency onto solid white so transparent QR PNGs don't turn solid black
            if pil_img.mode in ("RGBA", "LA") or (pil_img.mode == "P" and "transparency" in pil_img.info):
                rgba = pil_img.convert("RGBA")
                white_bg = Image.new("RGBA", rgba.size, (255, 255, 255, 255))
                pil_img = Image.alpha_composite(white_bg, rgba).convert("RGB")
            elif pil_img.mode != "RGB":
                pil_img = pil_img.convert("RGB")

            w, h = pil_img.size
            if max(w, h) > max_dimension:
                scale = max_dimension / float(max(w, h))
                new_size = (max(1, int(w * scale)), max(1, int(h * scale)))
                resampling = getattr(Image, "Resampling", Image)
                pil_img = pil_img.resize(new_size, resampling.LANCZOS)

            rgb = np.array(pil_img)
            return cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
    except Exception:
        pass

    # Fallback direct OpenCV buffer decode
    try:
        buf = np.frombuffer(raw_bytes, dtype=np.uint8)
        img = cv2.imdecode(buf, cv2.IMREAD_COLOR)
        return img
    except Exception:
        return None


def _add_quiet_zone(img: np.ndarray, border: int = 36) -> np.ndarray:
    """Adds a white quiet-zone margin around an image for tightly cropped QR screenshots."""
    if img.ndim == 2:
        return cv2.copyMakeBorder(img, border, border, border, border, cv2.BORDER_CONSTANT, value=255)
    return cv2.copyMakeBorder(img, border, border, border, border, cv2.BORDER_CONSTANT, value=[255, 255, 255])


def _try_zxing(frame: np.ndarray, aggressive: bool = False) -> Optional[str]:
    """Attempts QR decoding via zxing-cpp if available."""
    try:
        import zxingcpp
    except ImportError:
        return None

    formats = zxingcpp.BarcodeFormat.QRCode | zxingcpp.BarcodeFormat.MicroQRCode
    if hasattr(zxingcpp.BarcodeFormat, "RMQRCode"):
        formats = formats | zxingcpp.BarcodeFormat.RMQRCode

    configs = [
        {"binarizer": zxingcpp.Binarizer.LocalAverage, "try_denoise": False},
    ]
    if aggressive:
        configs.extend([
            {"binarizer": zxingcpp.Binarizer.GlobalHistogram, "try_denoise": False},
            {"binarizer": zxingcpp.Binarizer.LocalAverage, "try_denoise": True},
            {"binarizer": zxingcpp.Binarizer.FixedThreshold, "try_denoise": True},
        ])

    for cfg in configs:
        try:
            results = zxingcpp.read_barcodes(
                frame,
                formats=formats,
                try_rotate=True,
                try_downscale=True,
                try_invert=True,
                binarizer=cfg["binarizer"],
                try_denoise=cfg["try_denoise"],
            )
            for item in results:
                txt = (getattr(item, "text", None) or "").strip()
                if txt:
                    return txt
        except Exception:
            continue
    return None


def _try_opencv(frame: np.ndarray) -> Optional[str]:
    """Attempts QR decoding via OpenCV QRCodeDetector (multi + single)."""
    detector = cv2.QRCodeDetector()
    try:
        ok, decoded_info, _, _ = detector.detectAndDecodeMulti(frame)
        if ok and decoded_info:
            for d in decoded_info:
                if d and d.strip():
                    return d.strip()
    except Exception:
        pass

    try:
        data, _, _ = detector.detectAndDecode(frame)
        if data and data.strip():
            return data.strip()
    except Exception:
        pass

    return None


def _try_pyzbar(frame: np.ndarray) -> Optional[str]:
    """Optional pyzbar fallback if system ZBar library is present."""
    try:
        from pyzbar.pyzbar import decode as zbar_decode

        decoded = zbar_decode(frame)
        if decoded:
            txt = decoded[0].data.decode("utf-8", errors="ignore").strip()
            if txt:
                return txt
    except Exception:
        pass
    return None


def _decode_candidate(frame: np.ndarray, aggressive_zxing: bool = False) -> Optional[str]:
    """Runs available decoders against a single preprocessed frame."""
    if frame is None or frame.size == 0:
        return None
    for fn in (
        lambda f: _try_zxing(f, aggressive=aggressive_zxing),
        _try_opencv,
        _try_pyzbar,
    ):
        res = fn(frame)
        if res:
            return res
    return None


def _generate_preprocessing_candidates(bgr: np.ndarray) -> List[Tuple[np.ndarray, bool]]:
    """
    Produces ordered preprocessing candidates (frame, aggressive_zxing) targeting:
    - tightly cropped QRs (white quiet-zone padding)
    - colored stylized payment QRs (Paytm blue/navy, PhonePe purple)
    - tall mobile app screenshots with surrounding UI banners (center ROI crop)
    - dark-mode inverted QRs
    - dotted/rounded modules and uneven lighting (CLAHE, Otsu, adaptive, morph close)
    - very small or very large resolutions
    """
    candidates: List[Tuple[np.ndarray, bool]] = []
    padded = _add_quiet_zone(bgr, border=40)
    gray = cv2.cvtColor(padded, cv2.COLOR_BGR2GRAY)

    # 1. Fast primary passes
    candidates.append((padded, True))
    candidates.append((gray, True))

    # 2. Tall smartphone screenshot center crop (e.g., Paytm / GPay / PhonePe screenshot)
    h, w = bgr.shape[:2]
    if h > w * 1.25:
        top = int(h * 0.15)
        bottom = int(h * 0.85)
        center_crop = _add_quiet_zone(bgr[top:bottom, :], border=40)
        candidates.append((center_crop, True))
        candidates.append((cv2.cvtColor(center_crop, cv2.COLOR_BGR2GRAY), True))

    # 3. Color channel isolation (turns colored Paytm/GPay QR bars crisp against light bg)
    blue_ch, green_ch, red_ch = cv2.split(padded)
    candidates.append((red_ch, False))
    candidates.append((green_ch, False))
    candidates.append((blue_ch, False))

    # 4. Inverted grayscale (dark-mode QR codes: light modules on dark bg)
    inv_gray = cv2.bitwise_not(gray)
    candidates.append((inv_gray, True))

    # 5. CLAHE contrast enhancement + Otsu thresholding
    clahe = cv2.createCLAHE(clipLimit=2.5, tileGridSize=(8, 8)).apply(gray)
    candidates.append((clahe, True))
    _, otsu = cv2.threshold(clahe, 0, 255, cv2.THRESH_BINARY | cv2.THRESH_OTSU)
    candidates.append((otsu, False))
    candidates.append((cv2.bitwise_not(otsu), False))

    # 6. Adaptive thresholding & morphological closing (bridges rounded/dotted Paytm modules)
    blurred = cv2.GaussianBlur(gray, (5, 5), 0)
    for block_size in (21, 41):
        adap = cv2.adaptiveThreshold(
            blurred, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, block_size, 4
        )
        candidates.append((adap, False))
        # Erode dark dots slightly (since foreground is 0, erode expands dark modules to bridge dots)
        kernel = np.ones((2, 2), np.uint8)
        connected = cv2.erode(adap, kernel, iterations=1)
        candidates.append((connected, False))

    # 7. Resolution normalization passes (downscale huge screenshots or upscale tiny QRs)
    max_dim = max(padded.shape[:2])
    min_dim = min(padded.shape[:2])
    if max_dim > 1100:
        scale_down = 900.0 / float(max_dim)
        down = cv2.resize(
            gray,
            (max(1, int(gray.shape[1] * scale_down)), max(1, int(gray.shape[0] * scale_down))),
            interpolation=cv2.INTER_AREA,
        )
        candidates.append((down, True))
    if min_dim < 550:
        up = cv2.resize(gray, (gray.shape[1] * 2, gray.shape[0] * 2), interpolation=cv2.INTER_CUBIC)
        candidates.append((up, True))

    return candidates


def decode_qr_from_bytes(raw_bytes: bytes) -> Optional[str]:
    """Decodes a QR code string from raw image bytes using multi-stage CV pipeline."""
    bgr = _load_bgr_from_bytes(raw_bytes)
    if bgr is None:
        return None

    for frame, aggressive in _generate_preprocessing_candidates(bgr):
        decoded = _decode_candidate(frame, aggressive_zxing=aggressive)
        if decoded:
            return decoded

    return None


def decode_qr_from_path(image_path: str) -> Optional[str]:
    """Decodes a QR code string from an image file path."""
    if not image_path:
        return None
    try:
        with open(image_path, "rb") as fh:
            return decode_qr_from_bytes(fh.read())
    except Exception:
        return None


def _analyze_upi_payload(payload: str) -> str:
    """
    Analyzes UPI / Paytm / PhonePe / GPay payment URIs and produces a clear,
    safety-oriented verdict for both non-technical and technical users.
    """
    parsed = urlparse(payload)
    params = parse_qs(parsed.query)
    pa = (params.get("pa", [""])[0] or "").strip()
    pn = (params.get("pn", [""])[0] or "").strip()
    am = (params.get("am", [""])[0] or "").strip()
    mc = (params.get("mc", [""])[0] or "").strip()
    tn = (params.get("tn", [""])[0] or "").strip()
    embedded_url = (params.get("url", [""])[0] or "").strip()

    is_mandate = "mandate" in (parsed.netloc or "").lower()
    suspicious_notes = []
    if is_mandate:
        suspicious_notes.append("Requests a recurring UPI AutoPay mandate rather than a one-time payment.")
    if am:
        suspicious_notes.append(f"Pre-fills a fixed payment amount ({am}).")
    if embedded_url and not embedded_url.lower().startswith("https://"):
        suspicious_notes.append(f"Contains a non-HTTPS reference link ({embedded_url}).")

    payee_label = pn if pn else (pa if pa else "Unknown Merchant")
    vpa_label = pa if pa else "Not specified"

    if is_mandate:
        verdict_header = f"Suspicious — UPI AutoPay Mandate QR ({payee_label})"
    elif suspicious_notes:
        verdict_header = f"Safe (UPI Payment QR — Verify Amount & Recipient: {payee_label})"
    else:
        verdict_header = f"Safe — Verified UPI Payment QR ({payee_label})"

    details = [
        verdict_header,
        f"Payee / Merchant: {payee_label} | UPI ID (VPA): {vpa_label}",
        (
            "Simple Guide: This QR opens a UPI payment request in apps like Paytm, PhonePe, or Google Pay. "
            "Confirm the payee name and amount on your payment screen before entering your UPI PIN. "
            "Remember: you NEVER need to enter a UPI PIN to receive money."
        ),
        (
            f"Technical Details: Payment scheme '{parsed.scheme}://{parsed.netloc}', "
            f"VPA='{vpa_label}', Merchant Code (mc)='{mc or 'N/A'}', "
            f"Preset Amount='{am or 'User-entered'}'"
            + (f", Note='{tn}'" if tn else "")
            + "."
        ),
    ]
    if suspicious_notes:
        details.append("Caution Notes: " + " ".join(suspicious_notes))

    return "\n".join(details)


def _deterministic_url_fallback(url: str, audit_batch=None) -> str:
    """
    Produces a reliable security classification and detailed dual-audience explanation
    for a URL when the external Gemini LLM is unavailable or rate-limited.
    """
    from .utils import evaluate_url_heuristics, classify_audit_batch_threat
    from .content_analyzer import clean_technical_error

    parsed = urlparse(url if "://" in url else f"https://{url}")
    domain = (parsed.netloc or parsed.path.split("/")[0]).lower()
    scheme = (parsed.scheme or "https").lower()

    threat_eval = classify_audit_batch_threat(audit_batch) if audit_batch is not None else None
    heuristic_verdict, heuristic_reason = evaluate_url_heuristics(url)

    page_flags: List[str] = []
    page_title = ""
    if audit_batch and getattr(audit_batch, "url_audits", None):
        for a in audit_batch.url_audits:
            p_insp = getattr(a, "page_inspection", None)
            if p_insp:
                if getattr(p_insp, "page_title", "") and p_insp.page_title.lower() != "untitled page":
                    page_title = p_insp.page_title
                if getattr(p_insp, "red_flags", None):
                    page_flags.extend(p_insp.red_flags)

    if threat_eval and threat_eval.get("has_threat"):
        raw_reason = threat_eval.get("primary_reason") or heuristic_reason
        clean_reason = clean_technical_error(raw_reason)
        if threat_eval.get("is_confirmed_threat"):
            label = "Phishing / Malicious"
        else:
            label = "Suspicious"
        lines = [
            f"{label} — High-risk QR destination detected ({domain}).",
            (
                f"Simple Guide: Scanning this QR leads to '{domain}', which triggered security warnings "
                f"({clean_reason}). Do NOT enter passwords, OTPs, or card details on this site."
            ),
            (
                f"Technical Details: Target='{url}', Scheme='{scheme.upper()}', "
                f"Audit Reason='{clean_reason}'"
                + (f", Page Title='{page_title}'" if page_title else "")
                + (f", DOM Flags='{' | '.join(page_flags)}'" if page_flags else "")
                + "."
            ),
        ]
        return "\n".join(lines)

    if heuristic_verdict == "Suspicious":
        lines = [
            f"Suspicious — Caution advised for QR link ({domain}).",
            (
                f"Simple Guide: The decoded link raises security concerns ({heuristic_reason}). "
                "Verify that you trust the source before opening it."
            ),
            f"Technical Details: URL='{url}', Scheme='{scheme.upper()}', Heuristics='{heuristic_reason}'.",
        ]
        return "\n".join(lines)

    if scheme == "http":
        return "\n".join([
            f"Suspicious — Unencrypted HTTP QR link ({domain}).",
            (
                f"Simple Guide: This QR points to an unencrypted website ('http://' instead of 'https://'). "
                "Avoid entering sensitive data or passwords."
            ),
            f"Technical Details: Plaintext HTTP transport detected for host '{domain}'.",
        ])

    ssl_or_clean = "verified HTTPS destination with no active malware or phishing flags"
    if audit_batch and getattr(audit_batch, "url_audit_timeout", False):
        ssl_or_clean = "domain syntax appears standard, though live link inspection timed out"
    elif audit_batch is None:
        ssl_or_clean = "syntax and domain heuristics show no immediate phishing markers"

    return "\n".join([
        f"Safe — {domain} ({ssl_or_clean}).",
        (
            f"Simple Guide: This QR directs to '{domain}'. No known phishing signatures or malicious "
            "redirects were detected. Still verify the site address before logging in."
        ),
        (
            f"Technical Details: Target='{url}', Protocol='{scheme.upper()}', "
            + (f"Destination Page Title='{page_title}', " if page_title else "")
            + "Heuristics='Clean'."
        ),
    ])


def analyze_qr_payload(
    decoded_payload: str,
    audit_all_urls_func: Optional[Callable] = None,
    inspect_webpage_func: Optional[Callable] = None,
    llm_classifier_func: Optional[Callable] = None,
) -> str:
    """
    Analyzes any decoded QR payload (UPI/Paytm payment, HTTP/HTTPS URL, Wi-Fi, tel, text)
    and returns a structured verdict guaranteed not to crash on external API failures.
    """
    payload = (decoded_payload or "").strip()
    if not payload:
        return "❌ QR Code not detected."

    lower = payload.lower()

    # 1. UPI / Payment QR codes (Paytm, PhonePe, Google Pay, BHIM)
    if lower.startswith("upi://"):
        return _analyze_upi_payload(payload)

    # 2. Device action URIs (Wi-Fi, phone call, SMS, email, vCard)
    if lower.startswith("wifi:"):
        return "\n".join([
            "Suspicious — Wi-Fi Auto-Connect QR Code.",
            "Simple Guide: Scanning this QR asks your phone to join a Wi-Fi network automatically. Only connect if you trust the network owner, as malicious Wi-Fi hotspots can intercept unencrypted traffic.",
            f"Technical Details: Wi-Fi provisioning payload ({payload[:120]}).",
        ])
    if lower.startswith(("tel:", "sms:", "smsto:", "mailto:")):
        return "\n".join([
            "Safe — Contact / Action QR Code (Verify Before Confirming).",
            f"Simple Guide: This QR triggers a phone call, message, or email draft ({payload[:80]}). Check the recipient before sending.",
            f"Technical Details: Standard URI action scheme '{payload.split(':', 1)[0]}'.",
        ])

    # 3. Web URL or domain-like payload
    looks_like_url = lower.startswith(("http://", "https://", "www.")) or (
        "." in payload and " " not in payload and len(payload) < 2048
    )

    if not looks_like_url:
        return "\n".join([
            "Safe — Plain Text QR Code.",
            "Simple Guide: This QR contains plain informational text rather than a web link or payment request.",
            f"Technical Details: Non-executable text payload ({len(payload)} characters).",
        ])

    url_to_audit = payload if "://" in payload else f"https://{payload}"
    audit_batch = None

    if audit_all_urls_func is not None:
        try:
            audit_batch = audit_all_urls_func(url_to_audit, deadline_seconds=5.0)
        except Exception as exc:
            logger.warning("QR URL audit failed: %s", exc)
            audit_batch = None

    if (
        inspect_webpage_func is not None
        and audit_batch is not None
        and getattr(audit_batch, "has_links", False)
        and getattr(audit_batch, "url_audits", None)
    ):
        try:
            for audit in audit_batch.url_audits:
                if not getattr(audit, "is_ssrf_blocked", False) and getattr(audit, "final_url", None):
                    if not getattr(audit, "is_unsafe", False) or getattr(audit, "verdict", "").startswith("Suspicious"):
                        hops_count = len(getattr(audit, "hops", []))
                        insp = inspect_webpage_func(audit.final_url, redirect_hops_count=hops_count, timeout=2.0)
                        audit.page_inspection = insp
                        if insp.is_suspicious_page and not getattr(audit, "is_unsafe", False):
                            audit.is_unsafe = True
                            audit.verdict = f"Suspicious ({'; '.join(insp.red_flags[:1])})"
                            if hasattr(audit, "reasons"):
                                audit.reasons.extend(insp.red_flags)
                            if not getattr(audit_batch, "first_unsafe_url", None):
                                audit_batch.first_unsafe_url = audit.final_url
                                audit_batch.first_unsafe_reason = insp.red_flags[0] if insp.red_flags else "Hostile page signature"
                                audit_batch.is_unsafe = True
        except Exception as insp_err:
            logger.debug("QR page inspection error: %s", insp_err)

    # Deterministic threat check overrides LLM if confirmed threat or policy block
    if audit_batch is not None:
        from .utils import classify_audit_batch_threat
        threat_eval = classify_audit_batch_threat(audit_batch)
        if threat_eval.get("has_threat"):
            return _deterministic_url_fallback(url_to_audit, audit_batch=audit_batch)

    # Optional Gemini enrichment with guaranteed safe fallback
    if llm_classifier_func is not None:
        try:
            llm_verdict = (llm_classifier_func(url_to_audit) or "").strip()
            if llm_verdict:
                return llm_verdict
        except Exception as llm_err:
            logger.warning("QR LLM classification failed cleanly, using deterministic fallback: %s", llm_err)

    return _deterministic_url_fallback(url_to_audit, audit_batch=audit_batch)
