# Redblade Threat Modeling — STRIDE Reference

STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege) is the classification lens applied to whatever Phases 01-05 already found — this file doesn't introduce new detection logic, it structures how to reason about findings that already exist.

## Spoofing (Identity)

**Definition**: an attacker impersonates a user, service, or system component.

**Examples in app context**: a JWT with no signature validation (Phase 02 auth findings) lets an attacker forge any user's identity; a missing SPF/DMARC record (Phase 03/04 DNS findings) lets an attacker spoof mail from the domain; a subdomain takeover candidate (Phase 04) lets an attacker serve content as a trusted origin.

**Questions to ask**: Does any discovered authentication mechanism (JWT, session cookie, API key) lack a validation step that would let an attacker construct a forged identity? Does any discovered identity-provider fingerprint (Entra/Okta/SAML) have a federation or trust-boundary weakness noted in Phase 04's findings?

**MITRE ATT&CK mapping**: T1078 (Valid Accounts), T1556 (Modify Authentication Process), T1584 (Compromise Infrastructure — for spoofable trusted origins).

## Tampering (Data Integrity)

**Definition**: an attacker modifies data or code in transit or at rest without authorization.

**Examples in app context**: a mass-assignment finding (Phase 02) lets an attacker tamper with fields they shouldn't control; an unsigned/unvalidated webhook payload lets an attacker forge inbound events; a missing integrity check on a file upload (Phase 02) lets an attacker tamper with stored content.

**Questions to ask**: Does any discovered write-capable endpoint (Phase 05's method enumeration) accept fields beyond what's documented? Does any discovered integrity mechanism (webhook signature, checksum) show signs of being unenforced?

**MITRE ATT&CK mapping**: T1565 (Data Manipulation), T1195 (Supply Chain Compromise — for tampered dependencies from Phase 02's SCA findings).

## Repudiation (Non-Accountability)

**Definition**: an action occurs with no reliable record of who performed it, letting an actor deny responsibility.

**Examples in app context**: a sensitive action (fund transfer, admin change) with no audit-log entry noted anywhere in the findings; a shared/generic service-account credential (Phase 02 hardcoded-secret findings) that makes individual attribution impossible.

**Questions to ask**: Do any of the sensitive write-capable endpoints found in Phase 05 correspond to an action that, per the findings so far, has no visible logging/audit mechanism? Note this as a lower-confidence inference — logging is rarely directly observable from external recon or static analysis alone, so flag it as worth confirming rather than asserting confidently.

**MITRE ATT&CK mapping**: T1070 (Indicator Removal — the defensive-gap analog: absence of logging that would otherwise catch T1070).

## Information Disclosure

**Definition**: information is exposed to an actor not authorized to see it.

**Examples in app context**: the bulk of Phase 03/04's findings — exposed `.env`/`.git` paths, verbose error pages, leaked headers, hardcoded secrets from Phase 02, an IDOR finding that discloses another user's data.

**Questions to ask**: Which discovered disclosure findings are isolated (a version banner) versus which chain into something with real impact (a leaked secret that's still live, an IDOR that discloses PII at scale)? Rank by what's actually reachable, not by the count of disclosure findings alone.

**MITRE ATT&CK mapping**: T1552 (Unsecured Credentials), T1213 (Data from Information Repositories), T1590 (Gather Victim Network Information — for the recon-stage disclosures).

## Denial of Service

**Definition**: an attacker degrades or disables the system's availability.

**Examples in app context**: a missing-rate-limit finding (Phase 05) on an expensive endpoint; an unbounded GraphQL query depth (Phase 02); a resource-exhaustion path via a large-file upload with no size cap.

**Questions to ask**: Is there a discovered endpoint whose cost-per-request is high (a search, an export, a report generator) with no observed rate limiting or pagination cap? Per impact discipline, don't escalate a generic missing-rate-limit note to a DoS finding unless the specific endpoint's function makes the abuse scenario concrete.

**MITRE ATT&CK mapping**: T1499 (Endpoint Denial of Service), T1498 (Network Denial of Service) — Redblade never performs actual DoS testing; this category is about identifying the *exposure*, not exploiting it.

## Elevation of Privilege

**Definition**: an attacker gains capabilities beyond what they were authorized to have.

**Examples in app context**: a mass-assignment finding reaching a `role`/`is_admin` field (Phase 02); an IDOR that grants access to an admin-only resource; a privilege-escalation chain in a cloud IAM permission set (if Phase 09 already ran and its findings are in your context); a shadow API endpoint (Phase 05) performing an administrative action with no authorization check.

**Questions to ask**: Which discovered findings, individually MEDIUM or HIGH, would together cross a privilege boundary if chained? This is the category most likely to require you to actively chain multiple prior-phase findings together rather than reading any single one in isolation.

**MITRE ATT&CK mapping**: T1068 (Exploitation for Privilege Escalation), T1548 (Abuse Elevation Control Mechanism), T1078.004 (Valid Accounts: Cloud Accounts).

---

## Trust Boundaries

Identify where trust actually changes hands in the system you're modeling, based on what the prior phases actually observed — don't assume a generic architecture:

- **User ↔ Frontend**: the boundary where unauthenticated input first enters the system (any endpoint Phase 01/05 found that accepts user input before any auth check runs).
- **Frontend ↔ Backend**: where a client-side-only check (noted in Phase 02's business-logic findings, e.g. "MFA enforced client-side only") stops being trustworthy the moment it's not re-enforced server-side.
- **Backend ↔ Database**: where an IDOR/SQLi finding (Phase 02) or a directly-exposed database port (Phase 03's port scan) collapses this boundary.
- **Backend ↔ External Services**: where an SSRF finding (Phase 02), a webhook with no signature validation, or a third-party identity-provider federation (Phase 04's identity-fabric findings) extends trust outward in a way that can be abused.

Every attack path in your output should be traceable to a specific trust-boundary crossing — if a proposed path doesn't cross any boundary you can name, it's likely not a real attack path, just a restatement of a single finding.
