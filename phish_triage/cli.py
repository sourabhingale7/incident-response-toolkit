"""`phish-triage suspicious.eml [--json]`"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .analyzer import analyse, defang


def render_text(report, path: str) -> str:
    lines = [
        f"Phishing triage: {path}",
        "=" * 60,
        f"Verdict : {report.verdict} (score {report.score}/100)",
        f"Subject : {report.subject}",
        f"From    : {report.from_display_name} <{report.from_address}>",
        f"Reply-To: {report.reply_to or '-'}",
        f"Return  : {report.return_path or '-'}",
        f"Date    : {report.date}",
        "Auth    : " + (", ".join(f"{k.upper()}={v}" for k, v in sorted(report.auth.items())) or "none"),
        "",
        "Findings:",
        *(f"  {f}" for f in report.findings or ["  none"]),
        "",
        "Indicators (defanged, safe to paste into a ticket):",
        *(f"  url    {defang(u)}" for u in report.urls),
        *(f"  ip     {ip}" for ip in report.received_ips),
        *(f"  file   {a.filename}  sha256={a.sha256}" for a in report.attachments),
        "",
        "Next steps: see playbooks/phishing.md",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="phish-triage", description="Triage a suspicious .eml file offline.")
    parser.add_argument("eml", help="Path to the .eml file")
    parser.add_argument("--json", action="store_true", help="Print JSON (for SOAR / SIEM ingestion)")
    args = parser.parse_args(argv)

    report = analyse(Path(args.eml).read_bytes())
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        sys.stdout.write(render_text(report, args.eml))
    return 2 if report.score >= 60 else 1 if report.score >= 30 else 0


if __name__ == "__main__":
    raise SystemExit(main())
