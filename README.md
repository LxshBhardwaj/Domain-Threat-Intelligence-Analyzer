# Domain Threat Intelligence Analyzer (DTIA) v1.0
**Passive OSINT tool for domain threat analysis — Built for Intelligence & Risk Analysts**

Made by **Lakshya Bhardwaj**

---

## What is DTIA?
DTIA performs deep passive reconnaissance on any domain using public sources — no direct probing, no API keys required. It aggregates intelligence across 16 data points and produces a weighted risk score with an analyst-grade verdict.

---

## Who is it for?
- Threat Intelligence Analysts
- Risk & SOC Analysts
- OSINT Investigators
- Cybersecurity Researchers

---

## What it Analyzes
| Module | Data Points |
|--------|-------------|
| WHOIS | Age, registrar, privacy protection, lifecycle |
| DNS | SPF, DMARC, DKIM, MX, NS, A, TXT records |
| SSL / CT Logs | Cert count, subdomains, oldest certificate |
| Infrastructure | IP, ASN, ISP, country, reverse DNS |
| CDN / WAF | Cloudflare, Akamai, Fastly, Imperva, Sucuri |
| Wayback Machine | First seen, last seen, snapshot count |
| Blocklists | Spamhaus DBL, SURBL, URIBL |
| Content Signals | Disinformation patterns, suspicious keywords |
| Typosquats | 30 lookalike permutations with similarity score |

---

## Risk Engine
| Score | Classification |
|-------|---------------|
| 0 - 20 | TRUSTED |
| 21 - 40 | LOW |
| 41 - 60 | MEDIUM |
| 61 - 80 | HIGH |
| 81 - 100 | CRITICAL |

---

## Installation & Usage

```bash
# Clone
git clone https://github.com/LxshBhardwaj/Domain-Threat-Intelligence-Analyzer.git
cd Domain-Threat-Intelligence-Analyzer

# Install dependencies
pip install rich requests python-whois dnspython --break-system-packages

# Run
python3 DTIA.py
```

Enter any domain when prompted:

fake.com

Export options after scan:
[1] Save JSON Report

[2] Save HTML Report

[3] Search Another Domain

[4] Exit


