# Redblade Infra Scanning — AD & Cloud Attack Path Patterns

Reference catalog of the misconfiguration-combination classes that produce real privilege-escalation paths in Active Directory and cloud environments. None of these are dangerous in isolation — they're dangerous in combination, which is why an infra scan needs to check for the *pattern*, not just the individual setting.

## Active Directory Patterns

**Kerberos ticket-based credential attacks.** Requesting a service ticket for an account tied to a weak password, then cracking the ticket offline, works because the ticket is encrypted with a key derived from the service account's own password — this can be done entirely offline with no further contact against the domain controller after the initial ticket request. Flag any service account with a weak or never-rotated password as a high-priority finding, since this technique turns "weak password on one low-visibility service account" into "domain-wide credential exposure" with almost no detection surface.

**Delegation misconfigurations.** An account or computer configured to impersonate other users to other services more broadly than its actual job requires. Any delegation configuration should be checked against the principle of least privilege for the specific service it's meant to support — a broadly-scoped delegation grant is a standing escalation path even before any specific abuse technique is demonstrated.

**Replication-permission abuse.** An account holding directory-replication permissions normally reserved for domain controllers can request password-hash data for any account in the domain as if it were a legitimate DC. Audit which accounts hold these specific replication rights outside the actual domain controller computer accounts — any non-DC principal with this permission is a critical finding regardless of whether abuse has been demonstrated.

**Certificate-services misconfiguration.** An internal certificate authority issuing certificates usable for domain authentication under overly permissive enrollment policies lets a low-privilege requester obtain a certificate that authenticates as a much higher-privileged account. Audit certificate templates for enrollment rights that don't match the intended requester population, and for templates that allow the requester to specify an arbitrary subject alternative name.

**The unifying theme**: every pattern above involves a permission or configuration that is legitimate and necessary *somewhere* in a normal AD environment (some account needs to run Kerberos-authenticated services, some account needs delegation rights, domain controllers need replication rights, some templates need broad enrollment). The vulnerability is always in the specific *scope* — a permission granted more broadly than the legitimate use case requires. When reporting an AD finding, always state what the minimal necessary scope would have been, not just that the current scope is "too broad."

## Cloud IAM Patterns

See `vuln_hunting/enterprise_matrices.md`'s "Cloud IAM Escalation" section for the full per-provider permission-combination list (AWS, Azure, GCP). The same unifying principle applies: check for the *combination* of permissions that together enable escalation (e.g., the ability to pass a role to a compute service plus the ability to trigger that service), not just the presence of any single permission in isolation.

## How To Report an Attack-Path Finding

Unlike a single-vulnerability finding, an attack-path finding should describe the full chain: the starting point (what access level does the chain assume an attacker already has — ideally the lowest realistic starting point, like "any authenticated domain user" or "any user with `iam:PassRole`"), each hop in the chain with the specific permission/misconfiguration that enables it, and the end state (what the attacker gains at the end of the chain). A finding that only describes one hop in isolation without showing where it leads understates the real risk and gives the reader no way to prioritize the fix against other findings.
