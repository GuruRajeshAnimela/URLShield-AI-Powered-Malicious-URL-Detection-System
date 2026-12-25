"""Consistent URL feature extraction for both training and live prediction."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Any, Sequence
from urllib.parse import parse_qs, urlparse

import numpy as np
import pandas as pd

SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://")
HEX_ENCODING_RE = re.compile(r"%[0-9a-fA-F]{2}")
IPV4_IN_TEXT_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
REPEATED_CHAR_RE = re.compile(r"(.)\1{4,}")
TOKEN_SPLIT_RE = re.compile(r"[^a-zA-Z0-9]+")

SPECIAL_CHARS = set("?=&%@!$+,;~*#()[]")
VOWELS = set("aeiou")

SUSPICIOUS_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "update",
    "account",
    "secure",
    "bank",
    "paypal",
    "ebay",
    "apple",
    "microsoft",
    "amazon",
    "confirm",
    "password",
    "credential",
    "webscr",
    "billing",
    "suspend",
    "alert",
    "free",
    "bonus",
    "win",
    "cmd",
    "shell",
    "admin",
    "wp-admin",
    "wp-content",
    "wp-includes",
    "download",
    "install",
    "crack",
    "keygen",
    "token",
    "auth",
    "wallet",
    "crypto",
    "recover",
)

CMS_PATTERNS = (
    "index.php",
    "option=com_",
    "tmpl=component",
    "view=article",
    "wp-content",
    "wp-includes",
    "wp-admin",
    "joomla",
    "drupal",
    "modules.php",
)

SERVER_SCRIPT_EXTENSIONS = (".php", ".asp", ".aspx", ".jsp", ".cgi", ".pl")

EXECUTABLE_EXTENSIONS = (
    ".exe",
    ".apk",
    ".bin",
    ".bat",
    ".cmd",
    ".scr",
    ".msi",
    ".dll",
    ".sh",
    ".jar",
    ".ps1",
    ".vbs",
    ".zip",
    ".rar",
    ".7z",
    ".tar",
    ".gz",
)

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "goo.gl",
    "t.co",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "adf.ly",
    "short.to",
    "tiny.cc",
    "cutt.ly",
    "rb.gy",
    "rebrand.ly",
}

COMMON_TLDS = {
    "com",
    "org",
    "net",
    "edu",
    "gov",
    "io",
    "co",
    "uk",
    "de",
    "fr",
    "jp",
    "au",
    "ca",
    "in",
    "br",
    "ru",
    "info",
    "biz",
    "me",
    "us",
    "it",
    "es",
    "nl",
    "pl",
    "be",
}

# Full feature set returned by extract_url_features (includes display-only indicators)
FEATURE_NAMES: list[str] = [
    "url_length",
    "domain_length",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_special_chars",
    "num_subdomains",
    "num_params",
    "path_length",
    "query_length",
    "is_https",
    "has_ip_address",
    "suspicious_keywords_count",
    "has_unusual_patterns",
    "num_digits",
    "num_slashes",
    "num_question_marks",
    "num_equals",
    "num_ampersands",
    "num_at_symbols",
    "num_percent",
    "digit_ratio",
    "letter_ratio",
    "domain_digit_count",
    "domain_hyphen_count",
    "domain_vowel_ratio",
    "domain_entropy",
    "path_depth",
    "longest_token_length",
    "has_cms_pattern",
    "has_server_script",
    "has_executable_ext",
    "has_shortener",
    "shannon_entropy",
    "tld_length",
    "is_common_tld",
    "has_port",
]

# Scheme-invariant features used for model training/inference to avoid Kaggle dataset
# collection bias (benign DMOZ rows omit https:// while threat feeds retain schemes).
MODEL_FEATURE_NAMES: list[str] = [name for name in FEATURE_NAMES if name != "is_https"]


def _shannon_entropy(text: str) -> float:
    """Calculate character-level Shannon entropy of a string."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return float(entropy)


def _is_ip_host(hostname: str) -> bool:
    """Return True if hostname is an IPv4 or IPv6 literal."""
    if not hostname:
        return False
    clean_host = hostname.strip("[]")
    if not clean_host[0].isdigit() and ":" not in clean_host:
        return False
    try:
        ipaddress.ip_address(clean_host)
        return True
    except ValueError:
        return bool(IPV4_IN_TEXT_RE.fullmatch(clean_host))


def _canonicalize_for_features(raw_url: str) -> tuple[str, int]:
    """Strip scheme prefix and leading 'www.' for canonical lexical parsing, while recording is_https."""
    url = (raw_url or "").strip()
    scheme_match = SCHEME_RE.match(url)
    is_https = 0
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        is_https = int(scheme == "https")
        body = url[scheme_match.end():]
    else:
        body = url

    if body.lower().startswith("www."):
        body = body[4:]

    return body, is_https


def _safe_parse_body(body: str) -> tuple[str, str, str, int | None]:
    """Parse canonical scheme-stripped URL body safely."""
    parse_target = f"http://{body}"
    try:
        parsed = urlparse(parse_target)
        hostname = (parsed.hostname or "").lower()
        path = parsed.path or ""
        query = parsed.query or ""
        try:
            port = parsed.port
        except ValueError:
            port = None
    except ValueError:
        parts = body.split("/", 1)
        hostname = parts[0].split(":")[0].lower()
        path = f"/{parts[1]}" if len(parts) > 1 else ""
        query = ""
        port = None

    return hostname, path, query, port


def extract_url_features(raw_url: str) -> dict[str, float | int]:
    """Extract deterministic lexical and structural features from a URL string."""
    canonical_url, is_https = _canonicalize_for_features(raw_url)
    lower_url = canonical_url.lower()

    hostname, path, query, port = _safe_parse_body(canonical_url)

    url_length = len(canonical_url)
    domain_length = len(hostname)
    path_length = len(path)
    query_length = len(query)

    num_dots = canonical_url.count(".")
    num_hyphens = canonical_url.count("-")
    num_underscores = canonical_url.count("_")
    num_slashes = canonical_url.count("/")
    num_question_marks = canonical_url.count("?")
    num_equals = canonical_url.count("=")
    num_ampersands = canonical_url.count("&")
    num_at_symbols = canonical_url.count("@")
    num_percent = canonical_url.count("%")
    num_special_chars = sum(1 for ch in canonical_url if ch in SPECIAL_CHARS)

    num_digits = sum(1 for ch in canonical_url if ch.isdigit())
    num_letters = sum(1 for ch in canonical_url if ch.isalpha())
    digit_ratio = round(num_digits / url_length, 6) if url_length > 0 else 0.0
    letter_ratio = round(num_letters / url_length, 6) if url_length > 0 else 0.0

    has_ip = int(_is_ip_host(hostname) or bool(IPV4_IN_TEXT_RE.search(hostname)))

    domain_parts = [p for p in hostname.split(".") if p]
    if has_ip or len(domain_parts) <= 2:
        num_subdomains = 0
    else:
        num_subdomains = len(domain_parts) - 2

    tld = domain_parts[-1] if (not has_ip and len(domain_parts) >= 2) else ""
    tld_length = len(tld)
    is_common_tld = int(tld in COMMON_TLDS)

    domain_digit_count = sum(1 for ch in hostname if ch.isdigit())
    domain_hyphen_count = hostname.count("-")
    domain_letters = [ch for ch in hostname if ch.isalpha()]
    domain_vowel_ratio = (
        round(sum(1 for ch in domain_letters if ch in VOWELS) / len(domain_letters), 6)
        if domain_letters
        else 0.0
    )
    domain_entropy = round(_shannon_entropy(hostname), 6)

    if query:
        parsed_qs = parse_qs(query, keep_blank_values=True)
        num_params = len(parsed_qs) if parsed_qs else (query.count("&") + 1)
    else:
        num_params = 0

    path_segments = [seg for seg in path.split("/") if seg]
    path_depth = len(path_segments)

    tokens = [tok for tok in TOKEN_SPLIT_RE.split(canonical_url) if tok]
    longest_token_length = max((len(tok) for tok in tokens), default=0)

    suspicious_keywords_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lower_url)
    has_cms_pattern = int(any(pat in lower_url for pat in CMS_PATTERNS))

    lower_path = path.lower()
    has_server_script = int(
        any(
            lower_path.endswith(ext) or f"{ext}?" in lower_url
            for ext in SERVER_SCRIPT_EXTENSIONS
        )
    )
    has_executable_ext = int(
        any(
            lower_path.endswith(ext) or f"{ext}?" in lower_url
            for ext in EXECUTABLE_EXTENSIONS
        )
    )
    has_shortener = int(hostname in URL_SHORTENERS)

    has_double_slash_in_path = "//" in path
    has_punycode = "xn--" in hostname
    has_hex_encoding = bool(HEX_ENCODING_RE.search(canonical_url))
    has_repeated_chars = bool(REPEATED_CHAR_RE.search(canonical_url))
    has_port = int(port is not None and port not in (80, 443))

    has_unusual_patterns = int(
        num_at_symbols > 0
        or has_double_slash_in_path
        or has_punycode
        or has_hex_encoding
        or has_shortener == 1
        or has_port == 1
        or has_repeated_chars
    )

    shannon_entropy = round(_shannon_entropy(canonical_url), 6)

    return {
        "url_length": url_length,
        "domain_length": domain_length,
        "num_dots": num_dots,
        "num_hyphens": num_hyphens,
        "num_underscores": num_underscores,
        "num_special_chars": num_special_chars,
        "num_subdomains": num_subdomains,
        "num_params": num_params,
        "path_length": path_length,
        "query_length": query_length,
        "is_https": int(is_https),
        "has_ip_address": has_ip,
        "suspicious_keywords_count": suspicious_keywords_count,
        "has_unusual_patterns": has_unusual_patterns,
        "num_digits": num_digits,
        "num_slashes": num_slashes,
        "num_question_marks": num_question_marks,
        "num_equals": num_equals,
        "num_ampersands": num_ampersands,
        "num_at_symbols": num_at_symbols,
        "num_percent": num_percent,
        "digit_ratio": digit_ratio,
        "letter_ratio": letter_ratio,
        "domain_digit_count": domain_digit_count,
        "domain_hyphen_count": domain_hyphen_count,
        "domain_vowel_ratio": domain_vowel_ratio,
        "domain_entropy": domain_entropy,
        "path_depth": path_depth,
        "longest_token_length": longest_token_length,
        "has_cms_pattern": has_cms_pattern,
        "has_server_script": has_server_script,
        "has_executable_ext": has_executable_ext,
        "has_shortener": has_shortener,
        "shannon_entropy": shannon_entropy,
        "tld_length": tld_length,
        "is_common_tld": is_common_tld,
        "has_port": has_port,
    }


def extract_features_matrix(
    urls: Sequence[str] | pd.Series,
    feature_names: Sequence[str] = MODEL_FEATURE_NAMES,
) -> pd.DataFrame:
    """Convert a sequence of URL strings into an ordered feature DataFrame."""
    cols = list(feature_names)
    matrix = np.empty((len(urls), len(cols)), dtype=np.float32)
    for idx, raw_url in enumerate(urls):
        feats = extract_url_features(str(raw_url))
        matrix[idx] = [feats[c] for c in cols]
    return pd.DataFrame(matrix, columns=cols)


def get_display_features(features: dict[str, Any]) -> dict[str, Any]:
    """Return a clean subset of extracted URL features for UI presentation."""
    return {
        "url_length": int(features["url_length"]),
        "domain_length": int(features["domain_length"]),
        "path_length": int(features["path_length"]),
        "num_dots": int(features["num_dots"]),
        "num_hyphens": int(features["num_hyphens"]),
        "num_underscores": int(features["num_underscores"]),
        "num_special_chars": int(features["num_special_chars"]),
        "num_subdomains": int(features["num_subdomains"]),
        "num_params": int(features["num_params"]),
        "num_digits": int(features["num_digits"]),
        "num_slashes": int(features["num_slashes"]),
        "is_https": bool(features["is_https"]),
        "has_ip_address": bool(features["has_ip_address"]),
        "suspicious_keywords_count": int(features["suspicious_keywords_count"]),
        "has_unusual_patterns": bool(features["has_unusual_patterns"]),
    }
