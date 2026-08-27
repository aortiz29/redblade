# Redblade Vulnerability Hunting — Enterprise Attack Matrices

Detailed per-platform tactics for engagements that include enterprise identity or infrastructure targets. Confirm explicit scope before applying any of this — several of these platforms are multi-tenant SaaS, where a misstep can have blast radius beyond the engagement.

## Microsoft 365 / Entra ID

Start from the OIDC/tenant discovery metadata (see Phase 04's Identity Fabric Mapping) to confirm the tenant GUID and federation type before attempting anything else.

**Credential validation error-code taxonomy** — worth memorizing, since several specific error codes only ever appear *after* the password has already been validated as correct:
- A Conditional Access block, an MFA/strong-auth-required response, or a device-compliance-required response all confirm the password was correct even though the login "failed."
- This distinction is the difference between a spray that correctly identifies valid credentials behind MFA (a real, reportable finding: these accounts have this exact password) versus one that just generates noisy failed-login telemetry with no actionable output.

**Pacing discipline is not optional**: rate-limiting ("smart lockout") counts failures across every protocol that touches the same authentication backend, including legacy protocols — track a single shared attempt-counter per account across every technique used. Stay strictly serial with randomized delay between attempts; concurrent requests can trip a *separate*, IP-reputation-based anti-abuse layer that produces a flood of false lockout signals, wasting the engagement's limited attempt budget and generating noise that looks worse to defenders than what's actually happening.

**Beyond credential attacks**: OAuth application-registration abuse (a malicious app requesting broad delegated permissions, then tricking a user into consenting); Conditional Access bypass via a differently-scoped client ID or a less-restricted API resource; token theft (primary refresh tokens, access tokens, or a hijacked session cookie) bypasses MFA entirely after the fact, since MFA only gates the *initial* authentication.

## Okta

The authentication endpoint reveals, on a failed login against a *valid* username, exactly which second factors are configured for that account — a materially useful reconnaissance step distinct from simple enumeration, since it identifies accounts with a weak factor (SMS, a knowledge-based question) versus a strong one (WebAuthn/hardware key) before spending further effort.

**Pattern worth internalizing from real-world Okta compromises**: multiple publicly documented incidents trace back to a third party with legitimate support/administrative access to the Okta tenant itself, not a flaw in Okta's own authentication logic — help-desk social engineering to obtain super-admin access, a support employee's own device compromise, or a browser-synced credential leak. An Okta-focused assessment should weight social-engineering-resistance of the help desk and least-privilege scoping of admin roles at least as heavily as any purely technical check.

## VMware vCenter

vCenter and its component products have a dense history of pre-authentication remote-code-execution vulnerabilities (SOAP/DCE-RPC parsing flaws, unauthenticated file-upload endpoints, template-injection in bundled identity-management components). A version-fingerprint-first approach is disproportionately effective here — identifying the exact patch level from a banner or build-string endpoint often directly answers "is this exploitable" without further probing. Treat version/patch-level identification as the highest-priority first step.

## Enterprise VPN Appliances

Every major vendor (Cisco ASA/AnyConnect, Fortinet FortiGate, Citrix ADC/Gateway, Palo Alto GlobalProtect, Pulse Secure/Ivanti Connect Secure, SonicWall, F5 BIG-IP) has had at least one pre-authentication path-traversal-to-file-read or memory-corruption-to-RCE vulnerability disclosed in recent years. These appliances are disproportionately valuable targets because compromising one grants a foothold directly inside the internal network perimeter, bypassing most other external controls.

Workflow: fingerprint the vendor and exact version from the login-portal cookie name and any exposed version string, cross-reference against that vendor's advisory history for the exact build, and treat any appliance more than a year or two behind current patches as a high-priority finding on fingerprint alone — before attempting exploitation. SAML metadata for these appliances is almost always anonymously retrievable and worth a secondary check for weak signing configuration (`AuthnRequestsSigned="false"`).

## On-Premises SharePoint

Carries substantially more risk than SharePoint Online for two reasons: on-prem instances frequently run past their support end-of-life (permanently unpatched against anything disclosed after that date), and the legacy SOAP-based authentication API often lacks the same lockout/rate-limiting behavior as the modern UI login form even when the modern form has one configured. A build-number/patch-level check against the vendor's advisory history is the highest-leverage first step, same as vCenter.

## Cloud IAM Escalation

The pattern is consistent across AWS, Azure, and GCP even though the exact API calls differ: **a small, well-known set of permissions, individually unremarkable, become a privilege-escalation path when granted together.** Check for combinations, not just individually-dangerous permissions:
- The ability to attach a policy to your own identity.
- The ability to create a new access key/credential for yourself or another principal.
- The ability to pass a role/identity to a compute or function service and then trigger that service to run with the passed identity's permissions.
- The ability to update an existing resource's code/configuration so it runs with elevated rights it wouldn't otherwise have.

An IAM audit should specifically enumerate the currently-held permission set and check it against this escalation-pattern list — the escalating combination is often much subtler than the endpoint permission it leads to, and checking only for "obviously dangerous" permissions like full-admin grants misses most real findings.

Every cloud provider's instance-metadata service (a fixed link-local address reachable only from inside a compute instance) is the standard mechanism through which an unrelated SSRF vulnerability converts into full cloud-credential theft — always escalate a confirmed SSRF against a cloud-hosted target to a metadata-endpoint reachability test rather than stopping at "the server made an outbound request."
