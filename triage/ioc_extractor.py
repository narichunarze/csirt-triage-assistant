"""Deterministic IOC extraction with regular expressions (no LLM involved).

Handles common "defanged" notation used in incident reports:
hxxp://, example[.]com, 192.168.1[.]1
"""

import ipaddress
import re

from pydantic import BaseModel, Field

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL = re.compile(r"\bhttps?://[^\s\"'<>()]+", re.IGNORECASE)
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.IGNORECASE)
_MD5 = re.compile(r"\b[a-f0-9]{32}\b", re.IGNORECASE)
_SHA1 = re.compile(r"\b[a-f0-9]{40}\b", re.IGNORECASE)
_SHA256 = re.compile(r"\b[a-f0-9]{64}\b", re.IGNORECASE)
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

# Words that look like domains but are file names in reports
_FILE_EXTENSIONS = {
    "exe", "dll", "pdf", "docx", "doc", "xlsx", "xls", "zip", "rar", "js", "ps1",
    "bat", "txt", "log", "png", "jpg", "iso", "lnk", "vbs", "py", "sh", "csv",
}


class IOCs(BaseModel):
    ipv4: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    emails: list[str] = Field(default_factory=list)
    md5: list[str] = Field(default_factory=list)
    sha1: list[str] = Field(default_factory=list)
    sha256: list[str] = Field(default_factory=list)
    cves: list[str] = Field(default_factory=list)

    def is_empty(self) -> bool:
        return not any(getattr(self, f) for f in type(self).model_fields)


def refang(text: str) -> str:
    """Turn defanged indicators back into their normal form."""
    text = re.sub(r"hxxp", "http", text, flags=re.IGNORECASE)
    text = re.sub(r"\[\.\]|\(\.\)|\{\.\}", ".", text)
    text = re.sub(r"\[:\]", ":", text)
    text = re.sub(r"\[@\]|\(at\)|\[at\]", "@", text, flags=re.IGNORECASE)
    return text


def _unique(items: list[str]) -> list[str]:
    seen, out = set(), []
    for item in items:
        key = item.lower()
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def extract_iocs(text: str) -> IOCs:
    text = refang(text)

    ips = [ip for ip in _IPV4.findall(text) if _is_valid_ip(ip)]
    urls = [u.rstrip(".,;") for u in _URL.findall(text)]
    emails = _EMAIL.findall(text)
    sha256 = _SHA256.findall(text)
    sha1 = [h for h in _SHA1.findall(text) if not any(h in s for s in sha256)]
    md5 = [h for h in _MD5.findall(text) if not any(h in s for s in sha256 + sha1)]

    email_domains = {e.split("@", 1)[1].lower() for e in emails}
    url_hosts = {re.sub(r"^https?://", "", u, flags=re.IGNORECASE).split("/")[0].split(":")[0].lower() for u in urls}
    domains = []
    for d in _DOMAIN.findall(text):
        tld = d.rsplit(".", 1)[-1].lower()
        if tld in _FILE_EXTENSIONS or _IPV4.fullmatch(d):
            continue
        domains.append(d.lower())
    # Keep domains seen in URLs/emails too (useful for blocking), but de-duplicate
    domains = _unique(domains + sorted(url_hosts | email_domains))
    domains = [d for d in domains if not _IPV4.fullmatch(d)]

    return IOCs(
        ipv4=_unique(ips),
        urls=_unique(urls),
        domains=domains,
        emails=_unique(emails),
        md5=_unique(md5),
        sha1=_unique(sha1),
        sha256=_unique(sha256),
        cves=_unique([c.upper() for c in _CVE.findall(text)]),
    )


def _is_valid_ip(ip: str) -> bool:
    try:
        ipaddress.IPv4Address(ip)
        return True
    except ValueError:
        return False
