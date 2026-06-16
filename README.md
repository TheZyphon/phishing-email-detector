# Phishing Email Detector
**TheZyphon | v1.0**

A Python CLI tool that analyzes emails for phishing indicators — no external libraries required.

---

## Features
- Parse `.eml` files or raw email text
- Header analysis (sender domain, Reply-To mismatch)
- Urgency & credential harvesting keyword detection
- Domain spoofing detection (typosquatting, suspicious TLDs)
- Link extraction & URL analysis (IP-based URLs, suspicious TLDs)
- Threat scoring → SAFE / SUSPICIOUS / PHISHING verdict
- Color-coded terminal report

---

## Requirements
- Python 3.7+
- No external libraries (stdlib only)

---

## Usage

### Analyze a .eml file
```bash
python detector.py --file email.eml
```

### Analyze raw text
```bash
python detector.py --text "From: admin@paypa1.com
Subject: Urgent: verify now

Click here immediately or your account will be locked."
```

### Interactive mode (type it in)
```bash
python detector.py --interactive
```

---

## Test it
```bash
# Should return PHISHING
python detector.py --file sample_phishing.eml

# Should return SAFE
python detector.py --file sample_legit.eml
```

---

## How scoring works

| Check                    | Score |
|--------------------------|-------|
| Urgency keywords         | +5 per keyword (max 25) |
| Credential harvesting    | +30 |
| Domain spoofing          | +20–35 |
| Reply-To mismatch        | +20 |
| Suspicious links         | +10 per link (max 30) |
| HTML-only email          | +10 |

| Score  | Verdict    |
|--------|------------|
| 0–24   | SAFE       |
| 25–49  | SUSPICIOUS |
| 50+    | PHISHING   |

---

## Project Structure
```
phishing-detector/
├── detector.py          # Main script
├── sample_phishing.eml  # Test phishing email
├── sample_legit.eml     # Test legit email
└── README.md
```

---

*Built as part of the TheZyphon cybersecurity portfolio.*
