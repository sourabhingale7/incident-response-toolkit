# Incident Response Toolkit

[![Tests](https://github.com/sourabhingale7/incident-response-toolkit/actions/workflows/tests.yml/badge.svg)](https://github.com/sourabhingale7/incident-response-toolkit/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

SOC playbooks for the incidents that happen most often in Microsoft 365, Entra ID and AWS environments, plus **phish-triage**, an offline tool that turns a reported email into a verdict and a list of defanged indicators in seconds.

Playbooks follow the **NIST SP 800-61** incident handling phases and include ready-to-run **KQL** hunting queries, **PowerShell / Microsoft Graph** and **AWS CLI** containment commands, and **MITRE ATT&CK** mappings.

## Playbooks

| Playbook | Covers | ATT&CK |
|---|---|---|
| [Reported phishing email](playbooks/phishing.md) | scoping recipients and clicks, purge, block, credential follow-up | T1566.001, T1566.002 |
| [Compromised Entra ID account](playbooks/compromised-entra-account.md) | sign-in and audit review, session revocation, MFA and consent clean-up | T1078.004, T1621, T1098, T1528 |
| [AWS access key exposed](playbooks/aws-access-key-exposed.md) | disabling the key, revoking issued sessions, CloudTrail hunt, history clean-up | T1552.001, T1078.004, T1496 |

## phish-triage

Parses an `.eml` file with the Python standard library only. It never opens links, renders HTML or runs attachments.

```bash
git clone https://github.com/sourabhingale7/incident-response-toolkit.git
cd incident-response-toolkit
python -m phish_triage tests/samples/phish-credential-harvest.eml
```

```
Verdict : MALICIOUS - likely phishing (score 100/100)
Subject : URGENT: Unusual sign-in activity - verify your account immediately
From    : Microsoft 365 Security <no-reply@microsoft-support.com>
Auth    : DKIM=none, DMARC=fail, SPF=fail

Findings:
  [+15] SPF fail
  [+25] DMARC fail
  [+20] Reply-To domain (protonmail.com) differs from From domain (microsoft-support.com)
  [+20] Link text shows one domain but points to another: login.microsoftonline.com -> 185.220.101.45
  [+15] Link points straight to an IP address: 185.220.101.45
  [+25] Risky attachment type: Security_Report.pdf.html
  ...
Indicators (defanged, safe to paste into a ticket):
  url    hxxp[://]185[.]220[.]101[.]45/login/microsoftonline
  ip     185.220.101.45
  file   Security_Report.pdf.html  sha256=c3ad2630...
```

**What it checks:** SPF / DKIM / DMARC results, Reply-To and Return-Path domain mismatches, display-name spoofing, links whose visible text points somewhere else, links to raw IPs, URL shorteners, punycode look-alike domains, risky or double-extension attachments (with SHA-256), and urgency or payment language.

`--json` prints a machine-readable report for a SOAR playbook or SIEM. The exit code is `2` for malicious, `1` for suspicious and `0` for low risk, so it can be scripted.

## Tests

```bash
pip install pytest
pytest -q
```

Sample emails in `tests/samples/` are synthetic; the domains and IPs are for illustration only.

## Author

Sourabh Ingale, Cloud Security Engineer · CEH · Microsoft SC-500, SC-300 · [LinkedIn](https://www.linkedin.com/in/soourabhingale7)
