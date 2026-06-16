"""
Phishing Email Detector
TheZyphon | v2.0
-----------------
Analyzes .eml files or raw email text for phishing indicators.
Usage:
    python detector.py --file email.eml
    python detector.py --file email.eml --output report.json
    python detector.py --text "paste email here"
    python detector.py --interactive
"""

import argparse
import email
import re
import sys
import json
import os
import urllib.parse
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser, Parser
from dataclasses import dataclass, field
from typing import Optional


# ─────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────

URGENCY_KEYWORDS = [
    "urgent", "immediately", "verify now", "act now", "account suspended",
    "account locked", "limited time", "within 24 hours", "within 48 hours",
    "click here", "confirm your identity", "unusual activity", "suspicious login",
    "your account will be", "failure to", "last warning", "final notice",
    "password expired", "billing issue", "update your information", "validate",
    "reactivate", "unauthorized access", "security alert", "verify your account"
]

CREDENTIAL_KEYWORDS = [
    "enter your password", "confirm your password", "enter your username",
    "social security", "credit card", "card number", "cvv", "bank account",
    "date of birth", "mother's maiden", "security question", "pin number",
    "login credentials", "enter your details", "verify your identity"
]

SUSPICIOUS_TLDS = [
    ".xyz", ".top", ".click", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".loan", ".win", ".download", ".stream", ".gdn", ".icu"
]

LEGIT_DOMAINS = [
    "google.com", "microsoft.com", "apple.com", "amazon.com", "paypal.com",
    "facebook.com", "twitter.com", "linkedin.com", "github.com", "instagram.com",
    "netflix.com", "spotify.com", "adobe.com", "dropbox.com", "zoom.us"
]

SPOOFED_PATTERNS = [
    r"paypa[l1]", r"g[o0]{2}gle", r"arnazon", r"micros[o0]ft",
    r"app[l1]e", r"netf[l1]ix", r"fac[e3]b[o0]{2}k", r"amaz[o0]n",
    r"supp[o0]rt.*secure", r"secure.*supp[o0]rt"
]


# ─────────────────────────────────────────────
# DATA STRUCTURE
# ─────────────────────────────────────────────

@dataclass
class AnalysisResult:
    sender: str = ""
    sender_domain: str = ""
    reply_to: str = ""
    subject: str = ""
    body: str = ""
    links: list = field(default_factory=list)

    # flags
    urgency_detected: bool = False
    credential_harvesting: bool = False
    domain_spoofing: bool = False
    reply_to_mismatch: bool = False
    suspicious_links: bool = False
    link_text_mismatch: bool = False
    html_only: bool = False

    # findings
    findings: list = field(default_factory=list)

    # score & verdict
    score: int = 0
    verdict: str = ""
    confidence: str = ""

    # v2.0
    threat_dna: str = ""


# ─────────────────────────────────────────────
# PARSER
# ─────────────────────────────────────────────

def parse_eml_file(filepath: str) -> dict:
    with open(filepath, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)
    return extract_parts(msg)


def parse_raw_text(raw: str) -> dict:
    msg = Parser(policy=policy.default).parsestr(raw)
    return extract_parts(msg)


def extract_parts(msg) -> dict:
    sender = str(msg.get("From", ""))
    reply_to = str(msg.get("Reply-To", ""))
    subject = str(msg.get("Subject", ""))
    content_type = msg.get_content_type()

    body = ""
    html_only = False

    if msg.is_multipart():
        plain_parts = []
        html_parts = []
        for part in msg.walk():
            ct = part.get_content_type()
            if ct == "text/plain":
                plain_parts.append(part.get_content())
            elif ct == "text/html":
                html_parts.append(part.get_content())
        if plain_parts:
            body = "\n".join(plain_parts)
        elif html_parts:
            body = strip_html(html_parts[0])
            html_only = True
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            body = payload.decode(errors="replace")
            if content_type == "text/html":
                body = strip_html(body)
                html_only = True

    return {
        "sender": sender,
        "reply_to": reply_to,
        "subject": subject,
        "body": body,
        "html_only": html_only,
        "raw_html": "",
    }


def strip_html(html: str) -> str:
    clean = re.sub(r"<style[^>]*>.*?</style>", "", html, flags=re.DOTALL | re.IGNORECASE)
    clean = re.sub(r"<script[^>]*>.*?</script>", "", clean, flags=re.DOTALL | re.IGNORECASE)
    clean = re.sub(r"<[^>]+>", " ", clean)
    clean = re.sub(r"\s+", " ", clean).strip()
    return clean


def extract_domain(email_str: str) -> str:
    match = re.search(r"@([\w.\-]+)", email_str)
    return match.group(1).lower() if match else ""


def extract_links(text: str) -> list:
    pattern = r"https?://[^\s\"'<>\)\]]+|www\.[^\s\"'<>\)\]]+"
    return list(set(re.findall(pattern, text)))


# ─────────────────────────────────────────────
# ANALYSIS CHECKS
# ─────────────────────────────────────────────

def check_urgency(result: AnalysisResult):
    combined = (result.subject + " " + result.body).lower()
    matched = [kw for kw in URGENCY_KEYWORDS if kw.lower() in combined]
    if matched:
        result.urgency_detected = True
        result.score += min(len(matched) * 5, 25)
        result.findings.append(("RED", f"Urgency language detected: {', '.join(matched[:4])}"))
    else:
        result.findings.append(("GREEN", "No urgency language found"))


def check_credential_harvesting(result: AnalysisResult):
    combined = (result.subject + " " + result.body).lower()
    matched = [kw for kw in CREDENTIAL_KEYWORDS if kw.lower() in combined]
    if matched:
        result.credential_harvesting = True
        result.score += 30
        result.findings.append(("RED", f"Credential harvesting phrases found: {', '.join(matched[:3])}"))
    else:
        result.findings.append(("GREEN", "No credential harvesting detected"))


def check_domain_spoofing(result: AnalysisResult):
    domain = result.sender_domain
    for pattern in SPOOFED_PATTERNS:
        if re.search(pattern, domain, re.IGNORECASE):
            result.domain_spoofing = True
            result.score += 35
            result.findings.append(("RED", f"Sender domain looks spoofed: {domain}"))
            return

    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            result.domain_spoofing = True
            result.score += 20
            result.findings.append(("AMBER", f"Sender uses suspicious TLD: {domain}"))
            return

    for legit in LEGIT_DOMAINS:
        if legit in domain and domain != legit:
            result.domain_spoofing = True
            result.score += 25
            result.findings.append(("RED", f"Domain impersonates {legit}: {domain}"))
            return

    result.findings.append(("GREEN", f"Sender domain appears clean: {domain}"))


def check_reply_to_mismatch(result: AnalysisResult):
    if not result.reply_to:
        return
    sender_domain = extract_domain(result.sender)
    reply_domain = extract_domain(result.reply_to)
    if sender_domain and reply_domain and sender_domain != reply_domain:
        result.reply_to_mismatch = True
        result.score += 20
        result.findings.append(("RED", f"Reply-To mismatch: sender={sender_domain}, reply-to={reply_domain}"))
    else:
        result.findings.append(("GREEN", "Reply-To matches sender domain"))


def check_links(result: AnalysisResult):
    if not result.links:
        return

    suspicious = []
    for link in result.links:
        parsed = urllib.parse.urlparse(link)
        domain = parsed.netloc.lower()

        for tld in SUSPICIOUS_TLDS:
            if domain.endswith(tld):
                suspicious.append(f"{domain} (suspicious TLD)")
                break

        for pattern in SPOOFED_PATTERNS:
            if re.search(pattern, domain, re.IGNORECASE):
                suspicious.append(f"{domain} (spoofed domain)")
                break

        if re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", domain):
            suspicious.append(f"{link[:50]} (IP address URL)")

        if len(link) > 100:
            suspicious.append(f"{link[:60]}... (excessively long URL)")

    if suspicious:
        result.suspicious_links = True
        result.score += min(len(suspicious) * 10, 30)
        result.findings.append(("RED", f"Suspicious links found: {suspicious[0]}"))
        if len(suspicious) > 1:
            result.findings.append(("RED", f"...and {len(suspicious)-1} more suspicious URL(s)"))
    else:
        found = len(result.links)
        result.findings.append(("GREEN" if found == 0 else "AMBER", f"{found} link(s) found — none flagged as suspicious"))


def check_html_only(result: AnalysisResult):
    if result.html_only:
        result.score += 10
        result.findings.append(("AMBER", "Email is HTML-only (no plain text version) — common in phishing"))


# ─────────────────────────────────────────────
# THREAT DNA  (v2.0)
# ─────────────────────────────────────────────

def generate_threat_dna(result: AnalysisResult) -> str:
    """
    Generates a one-line threat intelligence summary describing
    the attack technique — like a fingerprint of the attack.
    """
    if result.verdict == "SAFE":
        return "No threat indicators detected. Email appears legitimate."

    parts = []

    # Attack type
    if result.credential_harvesting and result.domain_spoofing:
        parts.append("Credential phishing")
    elif result.credential_harvesting:
        parts.append("Credential harvesting attempt")
    elif result.urgency_detected and result.suspicious_links:
        parts.append("Urgency-driven redirect attack")
    elif result.suspicious_links:
        parts.append("Malicious link delivery")
    else:
        parts.append("Social engineering attempt")

    # Delivery mechanism
    if result.domain_spoofing:
        domain = result.sender_domain
        # figure out which brand is being spoofed
        for legit in LEGIT_DOMAINS:
            brand = legit.split(".")[0].capitalize()
            if brand.lower() in domain.lower():
                parts.append(f"via typosquatted {brand} domain")
                break
        else:
            parts.append(f"via spoofed sender domain ({domain})")

    # Evasion technique
    evasion = []
    if result.reply_to_mismatch:
        evasion.append("Reply-To hijacking")
    if result.html_only:
        evasion.append("HTML-only obfuscation")
    if result.suspicious_links:
        for level, text in result.findings:
            if "IP address" in text:
                evasion.append("IP-based payload delivery")
                break

    if evasion:
        parts.append("with " + " + ".join(evasion))

    # Urgency manipulation
    if result.urgency_detected:
        parts.append("leveraging fear/urgency manipulation")

    return " ".join(parts) + "."


# ─────────────────────────────────────────────
# SCORING & VERDICT
# ─────────────────────────────────────────────

def determine_verdict(result: AnalysisResult):
    s = result.score
    if s >= 50:
        result.verdict = "PHISHING"
        result.confidence = "High" if s >= 75 else "Medium"
    elif s >= 25:
        result.verdict = "SUSPICIOUS"
        result.confidence = "Medium" if s >= 35 else "Low"
    else:
        result.verdict = "SAFE"
        result.confidence = "High" if s <= 10 else "Medium"


# ─────────────────────────────────────────────
# MAIN ANALYZE
# ─────────────────────────────────────────────

def analyze(parts: dict) -> AnalysisResult:
    result = AnalysisResult(
        sender=parts["sender"],
        sender_domain=extract_domain(parts["sender"]),
        reply_to=parts["reply_to"],
        subject=parts["subject"],
        body=parts["body"],
        html_only=parts.get("html_only", False),
    )
    result.links = extract_links(result.body)

    check_urgency(result)
    check_credential_harvesting(result)
    check_domain_spoofing(result)
    check_reply_to_mismatch(result)
    check_links(result)
    check_html_only(result)

    determine_verdict(result)
    result.threat_dna = generate_threat_dna(result)
    return result


# ─────────────────────────────────────────────
# JSON EXPORT  (v2.0)
# ─────────────────────────────────────────────

def export_json(result: AnalysisResult, output_path: str):
    report = {
        "meta": {
            "tool": "Phishing Email Detector",
            "author": "TheZyphon",
            "version": "2.0",
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
        "email": {
            "from": result.sender,
            "reply_to": result.reply_to or None,
            "subject": result.subject,
            "links_found": result.links,
        },
        "verdict": {
            "result": result.verdict,
            "confidence": result.confidence,
            "score": result.score,
        },
        "threat_dna": result.threat_dna,
        "flags": {
            "urgency_language": result.urgency_detected,
            "credential_harvesting": result.credential_harvesting,
            "domain_spoofing": result.domain_spoofing,
            "reply_to_mismatch": result.reply_to_mismatch,
            "suspicious_links": result.suspicious_links,
            "html_only": result.html_only,
        },
        "findings": [
            {"severity": level, "detail": text}
            for level, text in result.findings
        ],
    }

    with open(output_path, "w") as f:
        json.dump(report, f, indent=2)

    return output_path


# ─────────────────────────────────────────────
# TERMINAL OUTPUT
# ─────────────────────────────────────────────

RESET  = "\033[0m"
BOLD   = "\033[1m"
RED    = "\033[91m"
AMBER  = "\033[93m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
DIM    = "\033[2m"
WHITE  = "\033[97m"

def color_verdict(verdict):
    if verdict == "PHISHING":
        return f"{RED}{BOLD}{verdict}{RESET}"
    if verdict == "SUSPICIOUS":
        return f"{AMBER}{BOLD}{verdict}{RESET}"
    return f"{GREEN}{BOLD}{verdict}{RESET}"

def color_finding(level, text):
    if level == "RED":
        return f"  {RED}✗{RESET} {text}"
    if level == "AMBER":
        return f"  {AMBER}⚠{RESET} {text}"
    return f"  {GREEN}✓{RESET} {text}"

def bool_flag(val):
    return f"{RED}YES{RESET}" if val else f"{GREEN}NO{RESET}"

def print_report(result: AnalysisResult, json_path: str = None):
    sep = f"{DIM}{'─' * 56}{RESET}"

    print()
    print(f"{CYAN}{BOLD}╔══════════════════════════════════════════════╗{RESET}")
    print(f"{CYAN}{BOLD}║   PHISHING EMAIL DETECTOR  |  TheZyphon v2.0 ║{RESET}")
    print(f"{CYAN}{BOLD}╚══════════════════════════════════════════════╝{RESET}")
    print()

    print(f"{DIM}FROM    :{RESET} {result.sender or 'N/A'}")
    print(f"{DIM}REPLY-TO:{RESET} {result.reply_to or 'N/A'}")
    print(f"{DIM}SUBJECT :{RESET} {result.subject or 'N/A'}")
    print(f"{DIM}LINKS   :{RESET} {len(result.links)} found")
    print()
    print(sep)

    print(f"\n  VERDICT  :  {color_verdict(result.verdict)}   (confidence: {result.confidence})")
    print(f"  SCORE    :  {result.score}/100\n")
    print(sep)

    # THREAT DNA
    print(f"\n{BOLD}  THREAT DNA{RESET}")
    print(f"  {CYAN}{result.threat_dna}{RESET}")
    print()
    print(sep)

    print(f"\n{BOLD}  THREAT FLAGS{RESET}")
    print(f"  Urgency Language      : {bool_flag(result.urgency_detected)}")
    print(f"  Credential Harvesting : {bool_flag(result.credential_harvesting)}")
    print(f"  Domain Spoofing       : {bool_flag(result.domain_spoofing)}")
    print(f"  Reply-To Mismatch     : {bool_flag(result.reply_to_mismatch)}")
    print(f"  Suspicious Links      : {bool_flag(result.suspicious_links)}")
    print(f"  HTML-Only Email       : {bool_flag(result.html_only)}")
    print()
    print(sep)

    print(f"\n{BOLD}  FINDINGS{RESET}")
    for level, text in result.findings:
        print(color_finding(level, text))
    print()
    print(sep)

    if result.links:
        print(f"\n{BOLD}  EXTRACTED LINKS{RESET}")
        for link in result.links[:8]:
            print(f"  {DIM}→{RESET} {link[:75]}")
        if len(result.links) > 8:
            print(f"  {DIM}...and {len(result.links) - 8} more{RESET}")
        print()
        print(sep)

    if json_path:
        print(f"\n  {GREEN}✓{RESET} Report exported → {BOLD}{json_path}{RESET}")

    print()


# ─────────────────────────────────────────────
# INTERACTIVE MODE
# ─────────────────────────────────────────────

def interactive_mode(output_path: str = None):
    print(f"\n{CYAN}{BOLD}[ PHISHING DETECTOR — INTERACTIVE MODE ]{RESET}")
    print(f"{DIM}Leave a field blank to skip it.{RESET}\n")

    sender  = input(f"{DIM}From (sender address) : {RESET}").strip()
    subject = input(f"{DIM}Subject line          : {RESET}").strip()
    print(f"{DIM}Email body (paste below, then type END on a new line):{RESET}")

    lines = []
    while True:
        line = input()
        if line.strip().upper() == "END":
            break
        lines.append(line)
    body = "\n".join(lines)

    raw = f"From: {sender}\nSubject: {subject}\n\n{body}"
    parts = parse_raw_text(raw)
    result = analyze(parts)

    saved_path = None
    if output_path:
        saved_path = export_json(result, output_path)

    print_report(result, saved_path)


# ─────────────────────────────────────────────
# CLI ENTRY
# ─────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Phishing Email Detector — TheZyphon v2.0",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python detector.py --file email.eml
  python detector.py --file email.eml --output report.json
  python detector.py --text "From: admin@paypa1.com\\nSubject: Urgent\\n\\nClick here"
  python detector.py --interactive
  python detector.py --interactive --output report.json
        """
    )
    parser.add_argument("--file",        help="Path to a .eml email file")
    parser.add_argument("--text",        help="Raw email text as a string")
    parser.add_argument("--interactive", action="store_true", help="Enter email details interactively")
    parser.add_argument("--output",      help="Export report as JSON to this path (e.g. report.json)")

    args = parser.parse_args()

    if args.file:
        parts = parse_eml_file(args.file)
        result = analyze(parts)
        saved_path = export_json(result, args.output) if args.output else None
        print_report(result, saved_path)
    elif args.text:
        parts = parse_raw_text(args.text)
        result = analyze(parts)
        saved_path = export_json(result, args.output) if args.output else None
        print_report(result, saved_path)
    elif args.interactive:
        interactive_mode(args.output)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
