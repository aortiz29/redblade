# Microsoft 365 + Entra ID Attack Chains

Hunt for Entra ID / Microsoft 365 environment weaknesses that enable lateral movement or privilege escalation.

## Detection Signals

- Entra ID authentication detected (Phase 04 identity-fabric findings)
- Azure AD / Microsoft 365 tenant domains in scope
- PowerShell/Office 365 CLI tools mentioned in source code

## Attack Chains to Test

### 1. Conditional Access Bypass

- **Detection**: Entra CA policies observed via `/azure/conditional-access`
- **Attack**: Token replay, device compliance bypass, location-based conditions
- **Evidence**: Valid tokens obtained in non-compliant context that should be blocked
- **Impact**: Lateral movement to M365 resources from attacker-controlled device

### 2. Service Principal Exploitation

- **Detection**: Azure service principal found in source code or environment
- **Attack**: Intercept refresh tokens, exploit shared secrets, enumerate Graph API permissions
- **Evidence**: Unauthorized Graph API calls impersonating service principal
- **Impact**: Read all user mail, calendars, files, Teams messages

### 3. Federation Weaknesses

- **Detection**: SAML/WS-Fed federation configured in Entra
- **Attack**: Forge SAML assertions if signing key is weak, abuse federation trust
- **Evidence**: Arbitrary user creation in tenant via forged SAML
- **Impact**: Persistent access as arbitrary user across all federated M365 services

### 4. Global Admin Enumeration + Targeted Phishing

- **Detection**: User enumeration endpoint available (Phase 05)
- **Attack**: Enumerate Global Admins via `/common/discovery/v2.0`, credential spray targeting them
- **Evidence**: List of Global Admin accounts, successful login as admin
- **Impact**: Full tenant compromise

### 5. OAuth App Consent Phishing

- **Detection**: Custom Azure App Registration that users grant consent to
- **Attack**: If app permissions are overly broad (Mail.Read, offline_access), abuse consent phishing + silent token grant
- **Evidence**: Offline refresh token obtained for user via phishing, used to access mail
- **Impact**: Access to user mail, OneDrive, Teams without MFA

## Questions to Ask

- Is token validation server-side or client-side only?
- Are service principal secrets exposed in source code or logs?
- Is SAML assertion validation weak (accepting unsigned assertions)?
- Are users enumerable (does /common endpoint leak existence)?
- Can arbitrary Azure apps get overly broad permissions?
- Are refresh tokens long-lived and not properly scoped?

## Test Order

1. Enumerate users (if Phase 05 found /common endpoint)
2. Check for weak SAML signing
3. Test service principal credential exposure
4. Test CA bypass via token replay
5. Test Azure app permission escalation
