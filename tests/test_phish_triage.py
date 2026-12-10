import json
from pathlib import Path

from phish_triage.analyzer import analyse, defang, domain_of, registrable
from phish_triage.cli import main

SAMPLES = Path(__file__).parent / "samples"
PHISH = SAMPLES / "phish-credential-harvest.eml"
LEGIT = SAMPLES / "legit-github-notification.eml"


def test_phish_is_flagged_malicious():
    report = analyse(PHISH.read_bytes())
    assert report.verdict.startswith("MALICIOUS")
    joined = " ".join(report.findings)
    for expected in ("DMARC fail", "Reply-To domain", "points to another", "IP address", "shortener", "Risky attachment"):
        assert expected in joined, expected


def test_legit_mail_is_low_risk():
    report = analyse(LEGIT.read_bytes())
    assert report.score < 30 and report.findings == []


def test_headers_and_indicators_are_extracted():
    report = analyse(PHISH.read_bytes())
    assert report.from_address == "no-reply@microsoft-support.com"
    assert report.auth == {"spf": "fail", "dkim": "none", "dmarc": "fail"}
    assert report.received_ips == ["185.220.101.45"]  # private 10.x hop is dropped
    assert "185.220.101.45" in report.domains and "bit.ly" in report.domains
    [attachment] = report.attachments
    assert attachment.filename == "Security_Report.pdf.html" and attachment.risky and len(attachment.sha256) == 64


def test_defang_and_domains():
    assert defang("https://evil.example.com/a") == "hxxps[://]evil[.]example[.]com/a"
    assert domain_of("https://user@login.example.co.uk:8443/x?y") == "login.example.co.uk"
    assert registrable("login.example.co.uk") == "example.co.uk"
    assert registrable("mail.google.com") == "google.com"


def test_cli_exit_codes_and_json(capsys):
    assert main([str(LEGIT)]) == 0
    capsys.readouterr()
    assert main([str(PHISH), "--json"]) == 2
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"].startswith("MALICIOUS") and data["score"] == 100


def test_handles_minimal_email():
    report = analyse(b"From: a@example.com\r\nSubject: hi\r\n\r\nhello")
    assert report.subject == "hi" and report.urls == [] and report.attachments == []
