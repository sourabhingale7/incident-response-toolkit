# Playbook: Compromised Microsoft Entra ID account

| | |
|---|---|
| **Trigger** | Entra ID Protection risky user, MFA fatigue alert, sign-in from an unexpected country, user report |
| **Severity** | High; **Critical** for admins or finance users |
| **MITRE ATT&CK** | T1078.004, T1621, T1098, T1114.003, T1528 |

## 1. Detection and analysis

Confirm the compromise and scope it. Replace `<upn>` with the user.

```kql
// Recent sign-ins: look for new IPs, countries, devices and user agents
SigninLogs
| where TimeGenerated > ago(14d) and UserPrincipalName =~ "<upn>"
| project TimeGenerated, ResultType, IPAddress, Country = tostring(LocationDetails.countryOrRegion),
          AppDisplayName, DeviceDetail, AuthenticationRequirement, RiskLevelDuringSignIn
| order by TimeGenerated desc
```

```kql
// What did the account change? (MFA methods, roles, app consents, inbox rules)
union
  (AuditLogs | where TimeGenerated > ago(14d) and tostring(InitiatedBy.user.userPrincipalName) =~ "<upn>"
             | project TimeGenerated, Source = "Entra", Operation = OperationName),
  (OfficeActivity | where TimeGenerated > ago(14d) and UserId =~ "<upn>"
             | where Operation in ("New-InboxRule", "Set-InboxRule", "Set-Mailbox", "Add-MailboxPermission")
             | project TimeGenerated, Source = "Exchange", Operation)
| order by TimeGenerated desc
```

Questions to answer: when did it start, from where, what data was accessed, were persistence mechanisms added?

## 2. Containment (do these in order, quickly)

```powershell
Connect-MgGraph -Scopes "User.ReadWrite.All","UserAuthenticationMethod.ReadWrite.All"
$upn = "<upn>"
Update-MgUser -UserId $upn -AccountEnabled:$false          # 1. block sign-in
Revoke-MgUserSignInSession -UserId $upn                    # 2. kill refresh tokens and sessions
# 3. reset the password through your normal process (forces re-authentication)
# 4. remove any MFA method the attacker registered:
Get-MgUserAuthenticationMethod -UserId $upn
```

- Remove attacker-created inbox rules, mailbox forwarding and mailbox delegations.
- Remove OAuth app consents granted during the compromise window (Entra *Enterprise applications → User consent*).
- If the user holds a privileged role, remove it until the investigation ends.

## 3. Eradication and recovery

- Re-enable the account only after the password is reset and MFA methods are verified with the user by phone or in person.
- Require phishing-resistant MFA (FIDO2 / Windows Hello / passkeys) or number matching for the user.
- Check whether the attacker sent internal phishing from the account (`EmailEvents` where sender is `<upn>`).

## 4. Post-incident

- Timeline, root cause (how were credentials obtained?) and data exposure assessment.
- If personal data was accessed, involve the DPO: under UK GDPR / India's DPDP Act there may be a duty to report.
- Improve: Conditional Access for risky sign-ins, block legacy authentication, restrict user consent to verified publishers.
