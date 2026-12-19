"""Indicator-of-compromise extraction (regex based, no network lookups).

Extraction only finds *candidate* indicators in text. It says nothing about
whether they are malicious.
"""
import ipaddress
import re

URL_RE = re.compile(r"""https?://[^\s"'<>]+""", re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)")
DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b")
HASH_RES = {
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
}
# Common file extensions that look like TLDs but are not domains.
FILE_EXT_FALSE_POSITIVES = {"exe", "dll", "bin", "txt", "log", "tmp", "zip", "ps1", "bat", "sh", "py", "js", "doc", "docx", "pdf"}


def refang(text: str) -> str:
    """Convert common defanged notation (hxxp, [.]) back to normal form for matching."""
    text = re.sub(r"hxxp(s?)://", r"http\1://", text, flags=re.I)
    return text.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")


def _dedupe(values):
    return list(dict.fromkeys(values))


def extract_indicators(text: str) -> dict[str, list[str]]:
    text = refang(text)
    result: dict[str, list[str]] = {}

    urls = _dedupe(u.rstrip(".,;)") for u in URL_RE.findall(text))
    emails = _dedupe(m.group(0) for m in EMAIL_RE.finditer(text))

    ips = []
    for cand in IPV4_RE.findall(text):
        try:
            ips.append(str(ipaddress.IPv4Address(cand)))
        except ValueError:
            continue  # e.g. 999.1.1.1
    ips = _dedupe(ips)

    hashes = {}
    consumed = []
    for kind in ("sha256", "sha1", "md5"):  # longest first
        found = _dedupe(h.lower() for h in HASH_RES[kind].findall(text))
        if found:
            hashes[kind] = found
            consumed.extend(found)

    # Domains: exclude IPs, hashes, file names, and keep hosts from URLs/emails visible.
    domains = []
    for d in DOMAIN_RE.findall(text):
        dl = d.lower()
        if dl.split(".")[-1] in FILE_EXT_FALSE_POSITIVES:
            continue
        if re.fullmatch(r"[\d.]+", dl):
            continue
        domains.append(dl)
    domains = _dedupe(domains)

    if ips:
        result["ipv4"] = ips
    if domains:
        result["domain"] = domains
    if urls:
        result["url"] = urls
    if emails:
        result["email"] = emails
    result.update(hashes)
    return result


def flat_indicators(indicators: dict[str, list[str]]) -> list[str]:
    return [v for vals in indicators.values() for v in vals]
