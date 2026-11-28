"""PhishGuard backend.

A small, defensive FastAPI service that inspects URLs / QR-decoded links,
scores phishing risk, optionally asks an LLM for a plain-English + Hinglish
explanation, and persists scans to Supabase.

Run locally:
    uvicorn backend.main:app --reload --port 8000
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

try:  # python-whois is optional at import time so the API still boots.
    import whois as python_whois  # type: ignore
except Exception:  # pragma: no cover - dependency may be missing
    python_whois = None

try:  # Supabase is optional; without it the app still works.
    from supabase import create_client  # type: ignore
except Exception:  # pragma: no cover
    create_client = None


load_dotenv()

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "").strip()
OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY", "").strip()
LLM_MODEL = os.getenv("LLM_MODEL", "gpt-4o-mini").strip()
OPENAI_BASE_URL = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
OPENROUTER_BASE_URL = os.getenv(
    "OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"
).rstrip("/")
SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip()
SUPABASE_KEY = os.getenv("SUPABASE_KEY", "").strip()

ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("ALLOWED_ORIGINS", "*").split(",")
    if origin.strip()
]

REQUEST_TIMEOUT = float(os.getenv("REQUEST_TIMEOUT", "12"))
MAX_REDIRECTS = 10
DOMAIN_AGE_RISK_DAYS = 30


# ---------------------------------------------------------------------------
# App / middleware
# ---------------------------------------------------------------------------

app = FastAPI(
    title="PhishGuard API",
    description="AI-powered Smart Link & QR Code Safety Scanner",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS or ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Supabase client (lazy, optional)
# ---------------------------------------------------------------------------

_supabase_client = None
_supabase_checked = False


def get_supabase():
    """Return a cached Supabase client, or None when unconfigured."""
    global _supabase_client, _supabase_checked
    if _supabase_checked:
        return _supabase_client
    _supabase_checked = True
    if not (create_client and SUPABASE_URL and SUPABASE_KEY):
        return None
    try:
        _supabase_client = create_client(SUPABASE_URL, SUPABASE_KEY)
    except Exception as exc:  # pragma: no cover - network/config issues
        print(f"[PhishGuard] Supabase init failed: {exc}")
        _supabase_client = None
    return _supabase_client


def save_scan(payload: dict[str, Any]) -> None:
    """Best-effort persistence. Never raises into the request path."""
    client = get_supabase()
    if not client:
        return
    try:
        client.table("scan_logs").insert(payload).execute()
    except Exception as exc:  # pragma: no cover
        print(f"[PhishGuard] Failed to save scan: {exc}")


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)


class ScanResponse(BaseModel):
    submitted_url: str
    final_url: str
    risk_score: int
    verdict: str
    reasons: list[str]
    ai_summary: str
    redirects: int
    https: bool
    ssl_valid: bool
    domain_age_days: int | None = None
    created_at: str


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "link",
    "zip", "mov", "rest", "fit", "cam", "surf", "icu", "buzz", "monster",
    "apk", "loan", "win", "vip", "country", "stream", "download",
}

# Targeted typosquats / brand-impersonation fragments.
BRAND_IMPERSONATION = [
    "paypa1", "paypal-", "paypal.", "paypal-secure", "paypalverify",
    "sbi-kyc", "sbi_kyc", "sbikyc", "sbi-online", "sbi-verify",
    "amaz0n", "amazon-", "amazon.", "amazonpay-", "amazon-offer",
    "faceb00k", "facebook-", "fb-login", "g00gle", "goog1e", "google-",
    "microsoft-", "ms-login", "apple-id", "appleid-", "icloud-",
    "netflix-", "netflix.", "icici-", "hdfc-", "axis-", "kotak-",
    "flipkart-", "irctc-", "whatsapp-", "instagram-", "telegram-",
    "binance-", "coinbase-", "metamask-",
]

LEET_TRANSLATION = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t"})


def normalize_url(raw: str) -> str:
    """Add a scheme if missing and strip surrounding whitespace."""
    value = (raw or "").strip().strip("\"'<>")
    if not value:
        raise ValueError("URL is empty")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "http://" + value
    return value


def is_ip_address(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def count_subdomains(hostname: str) -> int:
    parts = [p for p in hostname.split(".") if p]
    return max(len(parts) - 2, 0)


def has_excessive_subdomains(hostname: str) -> bool:
    return count_subdomains(hostname) > 3


def has_punycode(hostname: str) -> bool:
    return "xn--" in hostname.lower()


def matched_suspicious_tld(hostname: str) -> str | None:
    tld = hostname.rsplit(".", 1)[-1].lower() if "." in hostname else ""
    return tld if tld in SUSPICIOUS_TLDS else None


def looks_like_direct_apk(url: str) -> bool:
    path = urlparse(url).path.lower()
    return path.endswith(".apk") or ".apk?" in url.lower()


def brand_impersonation(hostname: str, full_url: str) -> tuple[bool, str | None]:
    haystack = f"{hostname}{urlparse(full_url).path}".lower()
    for fragment in BRAND_IMPERSONATION:
        if fragment in haystack:
            return True, fragment
    # L33t-speak check, e.g. "amaz0n", "g00gle", "paypa1".
    translated = haystack.translate(LEET_TRANSLATION)
    for brand in ("paypal", "amazon", "google", "facebook", "microsoft", "apple", "netflix"):
        if brand in translated and brand not in haystack:
            return True, brand
    return False, None


def check_ssl(hostname: str, port: int = 443) -> tuple[bool, str | None]:
    """Best-effort TLS handshake check. Returns (valid, error)."""
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=6) as sock:
            with context.wrap_socket(sock, server_hostname=hostname):
                return True, None
    except Exception as exc:  # noqa: BLE001 - intentionally broad
        return False, str(exc)


def get_domain_age_days(hostname: str) -> int | None:
    """Return domain age in days, or None when WHOIS is unavailable."""
    if not python_whois or not hostname:
        return None
    try:
        record = python_whois.whois(hostname)
        creation = record.creation_date
        if isinstance(creation, list):
            creation = creation[0] if creation else None
        if not isinstance(creation, datetime):
            return None
        if creation.tzinfo is None:
            creation = creation.replace(tzinfo=timezone.utc)
        return max((datetime.now(timezone.utc) - creation).days, 0)
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------------------
# Network inspection
# ---------------------------------------------------------------------------


async def follow_redirects(url: str) -> dict[str, Any]:
    """Fetch the URL, following redirects, and gather network facts."""
    result = {
        "final_url": url,
        "redirects": 0,
        "reachable": False,
        "https": urlparse(url).scheme == "https",
        "ssl_valid": False,
        "error": None,
    }
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/122.0 Safari/537.36 PhishGuard/1.0"
        )
    }
    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            max_redirects=MAX_REDIRECTS,
            timeout=REQUEST_TIMEOUT,
            verify=True,
            headers=headers,
        ) as client:
            response = await client.get(url)
            result.update(
                final_url=str(response.url),
                redirects=len(response.history),
                reachable=True,
                https=response.url.scheme == "https",
                ssl_valid=response.url.scheme == "https",
            )
    except httpx.HTTPError as exc:
        # Retry once without TLS verification to still learn the destination
        # (e.g. self-signed / expired certificate sites).
        result["error"] = f"{type(exc).__name__}: {exc}"
        try:
            async with httpx.AsyncClient(
                follow_redirects=True,
                max_redirects=MAX_REDIRECTS,
                timeout=REQUEST_TIMEOUT,
                verify=False,
                headers=headers,
            ) as client:
                response = await client.get(url)
                result.update(
                    final_url=str(response.url),
                    redirects=len(response.history),
                    reachable=True,
                    https=response.url.scheme == "https",
                    ssl_valid=False,
                )
        except Exception as retry_exc:  # noqa: BLE001
            result["error"] = f"Unreachable: {type(retry_exc).__name__}"
    except Exception as exc:  # noqa: BLE001 - never crash on odd input
        result["error"] = f"Unreachable: {type(exc).__name__}"

    return result


# ---------------------------------------------------------------------------
# Risk scoring
# ---------------------------------------------------------------------------


async def analyze_urls(submitted_url: str, network: dict[str, Any]) -> dict[str, Any]:
    """Deterministically score the link and collect human-readable reasons."""
    final_url = network.get("final_url") or submitted_url
    reasons: list[str] = []
    score = 0

    parsed = urlparse(final_url)
    hostname = (parsed.hostname or "").lower()

    # HTTPS / SSL
    if parsed.scheme != "https":
        score += 25
        reasons.append("Connection is not encrypted (no HTTPS).")
    else:
        ssl_ok = network.get("ssl_valid", False)
        if not ssl_ok:
            score += 25
            reasons.append("SSL certificate is invalid or could not be verified.")
        # Independent handshake check for extra confidence.
        handshake_ok, _ = await asyncio.to_thread(check_ssl, hostname)
        if not handshake_ok and ssl_ok:
            reasons.append("TLS handshake check failed; certificate may be misconfigured.")

    # Reachability
    if not network.get("reachable"):
        score += 20
        reasons.append("The link could not be reached or timed out.")

    # IP address in place of a domain
    if hostname and is_ip_address(hostname):
        score += 40
        reasons.append("Uses a raw IP address instead of a domain name.")

    # Punycode / homograph
    if has_punycode(hostname):
        score += 25
        reasons.append("Domain uses punycode (xn--), often used in homograph attacks.")

    # Excess subdomains
    if has_excessive_subdomains(hostname):
        score += 15
        reasons.append(
            f"Unusually deep subdomain chain ({count_subdomains(hostname)} levels) "
            "can hide the real domain."
        )

    # Suspicious TLD
    bad_tld = matched_suspicious_tld(hostname)
    if bad_tld:
        score += 20
        reasons.append(f"Uses a frequently abused top-level domain (.{bad_tld}).")

    # Direct APK download
    if looks_like_direct_apk(final_url):
        score += 35
        reasons.append("Link downloads an Android .apk file directly, a common malware vector.")

    # Brand impersonation
    impersonating, brand = brand_impersonation(hostname, final_url)
    if impersonating:
        score += 50
        reasons.append(
            f"Domain or path imitates a trusted brand ('{brand}'), a classic phishing signal."
        )

    # Redirect chain
    hops = network.get("redirects", 0)
    if hops >= 4:
        score += 15
        reasons.append(f"Long redirect chain ({hops} hops) used to obscure the destination.")
    elif hops >= 2:
        score += 5
        reasons.append(f"Multiple redirects detected ({hops} hops).")

    # URL obfuscation: credentials, '@', or encoded host
    if "@" in (parsed.netloc or ""):
        score += 25
        reasons.append("URL contains embedded credentials (@) that can disguise the host.")

    # WHOIS domain age
    domain_age = await asyncio.to_thread(get_domain_age_days, hostname) if hostname else None
    if domain_age is not None and domain_age < DOMAIN_AGE_RISK_DAYS:
        score += 30
        reasons.append(f"Domain is only {domain_age} days old (under 30 days is high risk).")

    score = max(0, min(score, 100))

    if score >= 70:
        verdict = "DANGEROUS"
    elif score >= 35:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    if not reasons:
        reasons.append("No obvious phishing indicators were detected.")

    return {
        "risk_score": score,
        "verdict": verdict,
        "reasons": reasons,
        "domain_age_days": domain_age,
        "hostname": hostname,
    }


# ---------------------------------------------------------------------------
# AI summary (OpenAI-compatible)
# ---------------------------------------------------------------------------


def rule_based_summary(verdict: str, score: int, reasons: list[str]) -> str:
    top = reasons[0] if reasons else "no major red flags were found"
    if verdict == "DANGEROUS":
        en = f"This link looks dangerous (risk {score}/100) because {top.lower()}"
        hi = "Yeh link khatarnaak lag raha hai — ise kholne se bachein aur apni details kabhi na daalein."
    elif verdict == "SUSPICIOUS":
        en = f"This link is suspicious (risk {score}/100). {top}"
        hi = "Yeh link thoda risky lag raha hai — bina verify kiye click na karein."
    else:
        en = f"This link appears safe (risk {score}/100), and {top.lower()}"
        hi = "Yeh link theek lag raha hai, lekin hamesha official website hi use karein."
    return f"{en} {hi}"


async def generate_ai_summary(
    submitted_url: str, final_url: str, verdict: str, score: int, reasons: list[str]
) -> str:
    """Ask an LLM for a concise English + Hinglish safety note."""
    use_openrouter = bool(OPENROUTER_API_KEY)
    api_key = OPENROUTER_API_KEY if use_openrouter else OPENAI_API_KEY
    if not api_key:
        return rule_based_summary(verdict, score, reasons)

    base_url = OPENROUTER_BASE_URL if use_openrouter else OPENAI_BASE_URL
    model = LLM_MODEL

    prompt = (
        "You are PhishGuard, a cybersecurity assistant. In exactly 2 short sentences, "
        "explain the risk to a non-technical user. The first sentence in simple English, "
        "the second in casual Hinglish. Be direct, do not use markdown.\n\n"
        f"Submitted URL: {submitted_url}\n"
        f"Final URL: {final_url}\n"
        f"Verdict: {verdict} (risk score {score}/100)\n"
        f"Detected issues: {'; '.join(reasons)}"
    )

    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": "You explain link safety briefly and clearly."},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.3,
        "max_tokens": 160,
    }
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    if use_openrouter:
        headers["HTTP-Referer"] = "https://phishguard.app"
        headers["X-Title"] = "PhishGuard"

    try:
        async with httpx.AsyncClient(timeout=20) as client:
            response = await client.post(
                f"{base_url}/chat/completions", json=payload, headers=headers
            )
            response.raise_for_status()
            data = response.json()
            text = data["choices"][0]["message"]["content"].strip()
            return text or rule_based_summary(verdict, score, reasons)
    except Exception as exc:  # noqa: BLE001
        print(f"[PhishGuard] LLM summary failed: {exc}")
        return rule_based_summary(verdict, score, reasons)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@app.get("/api/health")
async def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "supabase": get_supabase() is not None,
        "ai": bool(OPENAI_API_KEY or OPENROUTER_API_KEY),
    }


@app.post("/api/scan", response_model=ScanResponse)
async def scan(request: ScanRequest) -> ScanResponse:
    submitted_url = (request.url or "").strip()
    created_at = datetime.now(timezone.utc).isoformat()

    try:
        normalized = normalize_url(submitted_url)
        parsed = urlparse(normalized)
        if not parsed.hostname or not re.match(r"^[a-zA-Z0-9.-]+$", parsed.hostname):
            raise ValueError("Invalid hostname")
    except Exception:
        # Graceful, non-crashing response for malformed input.
        return ScanResponse(
            submitted_url=submitted_url,
            final_url="",
            risk_score=80,
            verdict="DANGEROUS",
            reasons=["The input is not a valid URL and could not be inspected."],
            ai_summary=rule_based_summary(
                "DANGEROUS", 80, ["The input is not a valid URL and could not be inspected."]
            ),
            redirects=0,
            https=False,
            ssl_valid=False,
            domain_age_days=None,
            created_at=created_at,
        )

    network = await follow_redirects(normalized)
    analysis = await analyze_urls(normalized, network)

    ai_summary = await generate_ai_summary(
        submitted_url=normalized,
        final_url=network.get("final_url", normalized),
        verdict=analysis["verdict"],
        score=analysis["risk_score"],
        reasons=analysis["reasons"],
    )

    result = ScanResponse(
        submitted_url=submitted_url,
        final_url=network.get("final_url", normalized),
        risk_score=analysis["risk_score"],
        verdict=analysis["verdict"],
        reasons=analysis["reasons"],
        ai_summary=ai_summary,
        redirects=network.get("redirects", 0),
        https=network.get("https", False),
        ssl_valid=network.get("ssl_valid", False),
        domain_age_days=analysis["domain_age_days"],
        created_at=created_at,
    )

    save_scan(
        {
            "submitted_url": result.submitted_url,
            "final_url": result.final_url,
            "risk_score": result.risk_score,
            "verdict": result.verdict,
            "reasons": result.reasons,
            "ai_summary": result.ai_summary,
        }
    )

    return result


@app.get("/api/scans/recent")
async def recent_scans(limit: int = 15) -> dict[str, Any]:
    """Return the latest community scans for the dashboard feed."""
    client = get_supabase()
    if not client:
        return {"items": [], "supabase": False}
    try:
        response = (
            client.table("scan_logs")
            .select("id,submitted_url,final_url,risk_score,verdict,ai_summary,created_at")
            .order("created_at", desc=True)
            .limit(max(1, min(limit, 50)))
            .execute()
        )
        return {"items": response.data or [], "supabase": True}
    except Exception as exc:  # pragma: no cover
        print(f"[PhishGuard] Failed to load recent scans: {exc}")
        return {"items": [], "supabase": True, "error": "Could not load scans"}


# ---------------------------------------------------------------------------
# Static frontend (mounted last so /api routes take precedence)
# ---------------------------------------------------------------------------

FRONTEND_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "frontend")
if os.path.isdir(FRONTEND_DIR):
    app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")


if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    uvicorn.run("backend.main:app", host="0.0.0.0", port=int(os.getenv("PORT", "8000")), reload=True)
