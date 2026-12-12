#!/usr/bin/env python3
"""Offline, defensive .eml triage helper. Does not visit URLs or execute attachments."""
from __future__ import annotations

import argparse
import html
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlparse


URL_RE = re.compile(r"""https?://[^\s<>"'()]+""", re.IGNORECASE)
AUTH_HEADERS = ("Authentication-Results", "Received-SPF", "Received", "Return-Path")


def get_body(message) -> str:
    chunks = []
    parts = message.walk() if message.is_multipart() else [message]
    for part in parts:
        if part.get_content_maintype() == "multipart":
            continue
        if part.get_content_type() not in ("text/plain", "text/html"):
            continue
        try:
            content = part.get_content()
        except Exception:
            payload = part.get_payload(decode=True) or b""
            content = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
        if part.get_content_type() == "text/html":
            content = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", content)
            content = re.sub(r"(?is)<[^>]+>", " ", content)
            content = html.unescape(content)
        chunks.append(str(content))
    return "\n".join(chunks)


def extract_urls(body: str) -> list[str]:
    found = []
    for match in URL_RE.findall(body):
        cleaned = match.rstrip(".,;:!?]")
        if cleaned not in found:
            found.append(cleaned)
    return found


def domain_of(address: str) -> str:
    parsed = urlparse(address if "://" in address else "//" + address)
    return (parsed.hostname or "").lower()


def assess(message, body: str, urls: list[str]) -> list[str]:
    flags = []
    from_address = parseaddr(message.get("From", ""))[1].lower()
    reply_address = parseaddr(message.get("Reply-To", ""))[1].lower()

    if from_address and reply_address and domain_of(from_address) != domain_of(reply_address):
        flags.append("Reply-To domain differs from the From address domain; verify whether this is expected.")

    auth = " ".join(str(v) for v in message.get_all("Authentication-Results", []))
    spf = re.search(r"\bspf=(pass|fail|softfail|neutral|none)\b", auth, re.I)
    dkim = re.search(r"\bdkim=(pass|fail|neutral|none)\b", auth, re.I)
    dmarc = re.search(r"\bdmarc=(pass|fail|bestguesspass|none)\b", auth, re.I)
    for label, match in (("SPF", spf), ("DKIM", dkim), ("DMARC", dmarc)):
        if match and match.group(1).lower() in ("fail", "softfail", "none"):
            flags.append(f"{label} result is {match.group(1).lower()} in the supplied Authentication-Results header; verify with trusted mail-system evidence.")

    if not auth:
        flags.append("No Authentication-Results header was found in this message; authentication status is unknown.")

    for url in urls:
        host = domain_of(url)
        if not host:
            flags.append(f"Could not determine a hostname for extracted URL: {url}")
        if re.search(r"@[^/]+", url):
            flags.append(f"URL contains user-info syntax; inspect carefully: {url}")

    if not flags:
        flags.append("No heuristic review flags were triggered. This does not establish that the email is safe.")
    return flags


def build_report(path: Path, message, body: str, urls: list[str], flags: list[str]) -> str:
    def safe(value: object) -> str:
        return str(value).replace("\n", " ").strip() or "Not provided"

    header_lines = []
    for name in AUTH_HEADERS:
        values = message.get_all(name, [])
        if values:
            header_lines.append(f"- **{name}:** " + " | ".join(safe(v) for v in values))
    if not header_lines:
        header_lines.append("- No selected authentication/routing headers were present.")

    url_lines = [f"- `{u}`" for u in urls] if urls else ["- No HTTP/HTTPS URLs extracted."]
    flag_lines = [f"- {f}" for f in flags]

    return f"""# Email Investigation Report

## Case details
- **Input file:** `{path.name}`
- **Subject:** {safe(message.get('Subject'))}
- **From:** {safe(message.get('From'))}
- **Reply-To:** {safe(message.get('Reply-To'))}
- **To:** {safe(message.get('To'))}
- **Date:** {safe(message.get('Date'))}
- **Message-ID:** {safe(message.get('Message-ID'))}

## Header observations
{chr(10).join(header_lines)}

## Extracted URLs
{chr(10).join(url_lines)}

## Items for analyst review
{chr(10).join(flag_lines)}

## Preliminary assessment
**Status: Requires human review.**

These automated checks are triage hints only. Confirm findings using trusted mail-system logs, approved reputation/intelligence sources, and organisational procedures. Do not treat a heuristic flag as proof of maliciousness or the absence of flags as proof of safety.

## Safety note
URLs were extracted as text only. This tool did not visit links, download files, or execute attachments.
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Perform offline triage of an authorised .eml file.")
    parser.add_argument("email_file", type=Path, help="Path to an .eml file")
    parser.add_argument("--output", type=Path, help="Optional Markdown report path")
    args = parser.parse_args()

    if not args.email_file.is_file():
        parser.error(f"Input file not found: {args.email_file}")
    if args.email_file.suffix.lower() != ".eml":
        parser.error("Input must be an .eml file")

    with args.email_file.open("rb") as handle:
        message = BytesParser(policy=policy.default).parse(handle)

    body = get_body(message)
    urls = extract_urls(body)
    flags = assess(message, body, urls)
    report = build_report(args.email_file, message, body, urls, flags)

    output = args.output or Path("reports") / f"{args.email_file.stem}_report.md"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(report, encoding="utf-8")
    print(f"Analysis complete. Report saved to: {output}")
    print(f"URLs extracted: {len(urls)}")
    print(f"Review flags: {len(flags)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
