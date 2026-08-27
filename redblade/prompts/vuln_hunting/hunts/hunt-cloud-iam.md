# Cloud IAM Escalation

Hunt for cloud IAM (AWS/GCP/Azure) privilege escalation paths.

## Detection Signals

- Cloud metadata endpoint accessible (169.254.169.254 for AWS, metadata.google.internal for GCP)
- Cloud SDK / CLI tools in source code
- IAM role names or service account references visible

## Attack Chains to Test

### 1. SSRF to Cloud Metadata

- **Detection**: SSRF vulnerability found in Phase 02 or 07
- **Attack**: If SSRF exists, try fetching metadata endpoint to obtain temporary credentials
- **Evidence**: Valid AWS/GCP/Azure credentials obtained via metadata endpoint
- **Impact**: Access to all resources the instance/service account can access

### 2. IAM Role Trust Boundary Bypass

- **Detection**: Assume role / service account impersonation possible
- **Attack**: If role trusts overly broad principals (e.g., any AWS principal in account, any GitHub repo), abuse trust
- **Evidence**: Attacker can assume role and access protected resources
- **Impact**: Privilege escalation to admin role

### 3. Overly Broad Permissions

- **Detection**: IAM policy attached to role/service account allows excessive actions
- **Attack**: If policy contains `*:*` or `s3:*` on `*`, use these to access/modify resources
- **Evidence**: Ability to list/modify IAM policies, access other accounts' resources
- **Impact**: Full cloud account compromise

### 4. Service Account Key Extraction

- **Detection**: Service account key refs in code or environment
- **Attack**: If key is accessible (hardcoded, in logs, in backup), use it to authenticate
- **Evidence**: Service account auth to cloud APIs succeeds
- **Impact**: All permissions of that service account

### 5. Cross-Account / Cross-Tenant Access

- **Detection**: Multiple AWS accounts / GCP projects / Azure subscriptions in scope
- **Attack**: If one account is compromised, attempt to assume roles in other accounts
- **Evidence**: Cross-account role assumption succeeds
- **Impact**: Lateral movement across organizational boundaries

## Questions to Ask

- Is SSRF present? Can metadata endpoint be reached?
- What IAM role is the application running as?
- What permissions does that role have?
- Is the role trust policy overly permissive?
- Are service account keys hardcoded or logged?
- Are there cross-account / cross-tenant trust relationships that can be abused?

## Test Order

1. Attempt SSRF to metadata endpoint if SSRF found in Phase 07
2. Enumerate IAM permissions of current credentials (get-role, get-policy, describe-role)
3. Test assume-role / service-account-impersonation for privilege escalation
4. Look for cross-account/tenant trust relationships
5. Attempt to access resources in other accounts/projects/subscriptions
