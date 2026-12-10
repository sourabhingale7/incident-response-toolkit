# Playbook: AWS access key exposed

| | |
|---|---|
| **Trigger** | Key found in a public repo (GitHub secret scanning, Gitleaks), AWS Health "exposed credentials" notice, GuardDuty `UnauthorizedAccess:IAMUser/*` or `CredentialAccess` finding |
| **Severity** | High; **Critical** if the key had admin rights or was used by an unknown IP |
| **MITRE ATT&CK** | T1552.001 (credentials in files), T1078.004, T1496 (resource hijacking, e.g. crypto-mining) |

## 1. Containment first (minutes matter: exposed keys are abused within minutes)

```bash
KEY=AKIA...        # the exposed key ID
USER=$(aws iam get-access-key-last-used --access-key-id $KEY --query UserName --output text)

aws iam update-access-key --user-name "$USER" --access-key-id "$KEY" --status Inactive   # disable, don't delete yet

# Invalidate any temporary credentials already issued from this user's sessions:
aws iam put-user-policy --user-name "$USER" --policy-name DenyOldSessions --policy-document '{
  "Version": "2012-10-17",
  "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*",
    "Condition": {"DateLessThan": {"aws:TokenIssueTime": "'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'"}}}]}'
```

Keep the key **inactive, not deleted**, until the investigation is done: CloudTrail searches by key ID still work either way, but a deleted key cannot be re-enabled if a production system breaks.

## 2. Detection and analysis

```kql
// Everything the key did (Sentinel, AWSCloudTrail table)
AWSCloudTrail
| where TimeGenerated > ago(30d)
| where UserIdentityAccessKeyId == "<AKIA...>"
| summarize Calls = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
            Regions = make_set(AWSRegion) by SourceIpAddress, EventName, ErrorCode
| order by FirstSeen asc
```

Look for: `CreateUser`, `CreateAccessKey`, `AttachUserPolicy` (persistence), `RunInstances` in unused regions (crypto-mining), `GetObject` / `ListBuckets` bursts (data theft), `StopLogging` / `DeleteTrail` (covering tracks).

## 3. Eradication

- Delete any IAM users, keys, roles or policies the attacker created; terminate instances they launched (check **all** regions).
- Remove the secret from the repository **history** (git filter-repo or BFG), not just the latest commit, then rotate every other secret that was in the same file.
- Replace long-lived keys with IAM roles (OIDC for CI/CD, instance profiles, IAM Identity Center for people).

## 4. Recovery and post-incident

- Issue a new key only if a role cannot be used, store it in AWS Secrets Manager, and set a rotation reminder.
- Check AWS Cost Explorer for unexpected spend; open a support case for billing review if mining occurred.
- Add Gitleaks to pre-commit hooks and CI (see [devsecops-pipeline-demo](https://github.com/sourabhingale7/devsecops-pipeline-demo)).
