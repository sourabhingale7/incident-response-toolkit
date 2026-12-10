# Playbook: Reported phishing email

| | |
|---|---|
| **Trigger** | User reports a suspicious email, or a Defender for Office 365 / Sentinel alert fires |
| **Severity** | Medium; **High** if anyone clicked, entered credentials or opened an attachment |
| **MITRE ATT&CK** | T1566.001 (attachment), T1566.002 (link), T1078 (valid accounts, if credentials were entered) |
| **Framework** | NIST SP 800-61 Rev. 2 phases |

## 1. Detection and analysis

1. Get the original message as `.eml` (Outlook: *More actions → Download*; or from the Defender submission).
2. Triage it offline:
   ```bash
   python -m phish_triage suspicious.eml          # human-readable report
   python -m phish_triage suspicious.eml --json   # for the ticket / SOAR
   ```
3. Check the defanged URLs, sender IPs and attachment SHA-256 hashes against threat intelligence (VirusTotal, AbuseIPDB, Microsoft Defender TI). **Never open the links or attachments on your workstation.**
4. Find everyone who received it (Sentinel / Defender Advanced Hunting):
   ```kql
   EmailEvents
   | where Timestamp > ago(7d)
   | where SenderFromAddress =~ "<sender>" or Subject has "<subject fragment>"
   | project Timestamp, RecipientEmailAddress, DeliveryAction, DeliveryLocation, NetworkMessageId
   ```
5. Find who clicked:
   ```kql
   UrlClickEvents
   | where Timestamp > ago(7d)
   | where Url has "<malicious domain>"
   | project Timestamp, AccountUpn, Url, ActionType, IsClickedThrough
   ```
6. If a user clicked through to a login page, check for a sign-in after the click from an unusual IP or country (`SigninLogs`). If found, also run [compromised-entra-account.md](compromised-entra-account.md).

## 2. Containment

- Purge the message from all mailboxes: Defender *Explorer → Take action → Soft delete*, or `New-ComplianceSearchAction -Purge -PurgeType SoftDelete`.
- Block the sender, domains and URLs in the Tenant Allow/Block List.
- Block attachment hashes in Defender for Endpoint (*Indicators → File hashes*).
- For users who entered credentials: revoke sessions and reset the password immediately.

## 3. Eradication and recovery

- Remove any inbox rules the attacker created (see the Sentinel rule *Inbox rule forwards or redirects mail*).
- If an attachment was opened, isolate the device in Defender for Endpoint and run a full scan before returning it.
- Confirm MFA is registered and phishing-resistant methods are in use for affected users.

## 4. Post-incident

- Record indicators, affected users, timeline and actions in the ticket.
- Tell the reporter the outcome (it encourages reporting).
- Tune: add the lure to user awareness training; review why the mail was delivered (SPF/DKIM/DMARC policy, Safe Links coverage).
