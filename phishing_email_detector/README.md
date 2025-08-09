# Phishing Email Detector (One-Day Project)

A simple Python CLI that scores an email's phishing risk and explains why. No external dependencies.

## Run

```bash
python3 phishing_detector.py --file samples/sample_phishing.txt
python3 phishing_detector.py --file samples/sample_benign.txt
python3 phishing_detector.py --text "Paste the email body here"
```

## What it checks
- Suspicious keywords (e.g., urgent, verify, password)
- Risky links:
  - URL shorteners (bit.ly, tinyurl, etc.)
  - Internationalized/punycode or mixed-script domains
  - Lookalike domains compared with a small brand list (demo)
- Risky attachment mentions (.zip, .exe, .html, etc.)
- Brand impersonation from free webmail senders
- Excessive urgency (!!!) or ALL CAPS

> Heuristics only — not a full email security product. Validate manually and report suspected phishing to relevant authorities (e.g., IC3 or your national CERT).

## Why these signals?
Based on public guidance from CISA, ENISA, Microsoft, and Google on common phishing indicators:
- CISA: Recognize & Report Phishing — https://www.cisa.gov/secure-our-world/recognize-and-report-phishing
- CISA: Phishing Tip Sheet (PDF) — https://www.cisa.gov/sites/default/files/2024-09/Secure-Our-World-Phishing-Tip-Sheet.pdf
- ENISA: Understanding and dealing with phishing — https://www.enisa.europa.eu/news/enisa-news/understanding-and-dealing-with-phishing-during-the-covid-19-pandemic
- Microsoft Support: Protect yourself from phishing — https://support.microsoft.com/en-us/windows/protect-yourself-from-phishing-0c7ea947-ba98-3bd9-7184-430e1f860a44
- Google Safety Center: Security tips — https://safety.google/security/security-tips/

## Project structure
```
phishing_email_detector/
├── phishing_detector.py
├── samples/
│   ├── sample_benign.txt
│   └── sample_phishing.txt
└── README.md
```

## License
MIT
