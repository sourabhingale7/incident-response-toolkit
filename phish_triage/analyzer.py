"""Analyse a suspicious email (.eml) and pull out what an analyst needs for triage.

Only the Python standard library is used, so the tool can run on a locked-down
analyst workstation. Nothing in the email is opened, rendered or fetched.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import asdict, dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html import unescape

URL_RE = re.compile(r"""https?://[^\s"'<>)\]]+""", re.IGNORECASE)
HREF_RE = re.compile(r"""<a\s[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>""", re.IGNORECASE | re.DOTALL)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*(\w+)", re.IGNORECASE)
TAG_RE = re.compile(r"<[^>]+>")

RISKY_EXTENSIONS = {
    ".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".hta", ".lnk", ".iso", ".img", ".bat", ".cmd",
    ".ps1", ".msi", ".docm", ".xlsm", ".pptm", ".one", ".html", ".htm", ".zip", ".rar", ".7z",
}
URGENCY_WORDS = (
    "urgent", "immediately", "suspended", "verify your account", "password expires", "unusual sign-in",
    "invoice", "payment", "wire transfer", "gift card", "action required", "final notice",
)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rebrand.ly"}


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    risky: bool


@dataclass
class Report:
    subject: str = ""
    from_address: str = ""
    from_display_name: str = ""
    reply_to: str = ""
    return_path: str = ""
    to: list[str] = field(default_factory=list)
    date: str = ""
    message_id: str = ""
    auth: dict[str, str] = field(default_factory=dict)
    received_ips: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    score: int = 0

    @property
    def verdict(self) -> str:
        if self.score >= 60:
            return "MALICIOUS - likely phishing"
        if self.score >= 30:
            return "SUSPICIOUS - investigate"
        return "LOW RISK - no strong indicators"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["verdict"] = self.verdict
        return data


def defang(value: str) -> str:
    """Make an indicator safe to paste into tickets and chat."""
    return value.replace("http", "hxxp", 1).replace(".", "[.]").replace("://", "[://]")


def domain_of(address_or_url: str) -> str:
    value = address_or_url.lower()
    if "://" in value:
        value = value.split("://", 1)[1].split("/", 1)[0].split("?", 1)[0]
        value = value.rsplit("@", 1)[-1].split(":", 1)[0]
    elif "@" in value:
        value = value.rsplit("@", 1)[1]
    return value.strip(".>")


def registrable(domain: str) -> str:
    """Rough 'example.co.uk' / 'example.com' without a public-suffix list."""
    parts = domain.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "gov", "ac"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _public_ips(headers: list[str]) -> list[str]:
    ips: list[str] = []
    for header in headers:
        for candidate in IPV4_RE.findall(header):
            try:
                ip = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if ip.is_global and candidate not in ips:
                ips.append(candidate)
    return ips


def _bodies(msg: EmailMessage) -> tuple[str, str]:
    text, html = [], []
    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        try:
            content = part.get_content()
        except (LookupError, UnicodeDecodeError):
            continue
        if part.get_content_type() == "text/plain":
            text.append(content)
        elif part.get_content_type() == "text/html":
            html.append(content)
    return "\n".join(text), "\n".join(html)


def analyse(raw: bytes) -> Report:
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)
    r = Report()

    r.subject = str(msg.get("Subject", ""))
    r.from_display_name, r.from_address = parseaddr(str(msg.get("From", "")))
    r.reply_to = parseaddr(str(msg.get("Reply-To", "")))[1]
    r.return_path = parseaddr(str(msg.get("Return-Path", "")))[1]
    r.to = [addr for _, addr in getaddresses([str(v) for v in msg.get_all("To", [])])]
    r.date = str(msg.get("Date", ""))
    r.message_id = str(msg.get("Message-ID", ""))

    for header in msg.get_all("Authentication-Results", []):
        for mechanism, result in AUTH_RE.findall(str(header)):
            r.auth.setdefault(mechanism.lower(), result.lower())

    r.received_ips = _public_ips([str(h) for h in msg.get_all("Received", [])])

    text, html = _bodies(msg)
    urls: list[str] = []
    mismatched_links: list[str] = []
    for href, label in HREF_RE.findall(html):
        if href.lower().startswith("http"):
            urls.append(href)
            shown = unescape(TAG_RE.sub("", label)).strip()
            if URL_RE.match(shown) and domain_of(shown) != domain_of(href):
                mismatched_links.append(f"{domain_of(shown)} -> {domain_of(href)}")
    urls += URL_RE.findall(text) + URL_RE.findall(TAG_RE.sub(" ", html))
    r.urls = list(dict.fromkeys(u.rstrip(".,;") for u in urls))
    r.domains = sorted({domain_of(u) for u in r.urls})

    for part in msg.iter_attachments():
        payload = part.get_payload(decode=True) or b""
        name = part.get_filename() or "(no name)"
        ext = "." + name.lower().rsplit(".", 1)[-1] if "." in name else ""
        r.attachments.append(
            Attachment(name, part.get_content_type(), len(payload), hashlib.sha256(payload).hexdigest(),
                       ext in RISKY_EXTENSIONS or name.lower().count(".") > 1)
        )

    _score(r, text + " " + TAG_RE.sub(" ", html), mismatched_links)
    return r


def _add(r: Report, points: int, finding: str) -> None:
    r.score = min(100, r.score + points)
    r.findings.append(f"[+{points}] {finding}")


def _score(r: Report, body: str, mismatched_links: list[str]) -> None:
    from_domain = domain_of(r.from_address) if r.from_address else ""

    for mechanism in ("spf", "dkim", "dmarc"):
        result = r.auth.get(mechanism)
        if result in {"fail", "softfail", "permerror"}:
            _add(r, 25 if mechanism == "dmarc" else 15, f"{mechanism.upper()} {result}")
        elif result is None:
            _add(r, 5, f"No {mechanism.upper()} result in Authentication-Results")

    if r.reply_to and from_domain and registrable(domain_of(r.reply_to)) != registrable(from_domain):
        _add(r, 20, f"Reply-To domain ({domain_of(r.reply_to)}) differs from From domain ({from_domain})")

    if r.return_path and from_domain and registrable(domain_of(r.return_path)) != registrable(from_domain):
        _add(r, 10, f"Return-Path domain ({domain_of(r.return_path)}) differs from From domain")

    brand_words = re.findall(r"[a-z]{4,}", r.from_display_name.lower())
    if brand_words and from_domain and not any(word in from_domain for word in brand_words):
        _add(r, 10, f"Display name '{r.from_display_name}' does not match sender domain {from_domain}")

    for link in mismatched_links:
        _add(r, 20, f"Link text shows one domain but points to another: {link}")

    for domain in r.domains:
        if domain in SHORTENERS:
            _add(r, 10, f"URL shortener hides the destination: {domain}")
        if IPV4_RE.fullmatch(domain):
            _add(r, 15, f"Link points straight to an IP address: {domain}")
        if domain.startswith("xn--") or ".xn--" in domain:
            _add(r, 15, f"Punycode domain (possible look-alike): {domain}")

    for attachment in r.attachments:
        if attachment.risky:
            _add(r, 25, f"Risky attachment type: {attachment.filename}")

    hits = [w for w in URGENCY_WORDS if w in (r.subject + " " + body).lower()]
    if hits:
        _add(r, min(15, 5 * len(hits)), "Urgency or payment language: " + ", ".join(hits[:4]))
