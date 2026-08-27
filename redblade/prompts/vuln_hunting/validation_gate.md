# Redblade Vulnerability Hunting — The 7-Question Validation Gate

Before any finding from this phase gets reported, it must survive all seven questions below, asked in order. Any "no" answer routes to REJECT, with one explicit exception noted at Q6, which routes to a severity downgrade instead of a kill.

## The Seven Questions

**Q1 — Is this immediately actionable?**
Can you write out, step by step, exactly what an attacker does — with a real, concrete request — right now? If you can't fill in a real, copy-pasteable request for the exploitation step, the finding isn't ready. `REJECT` if you can't produce this.

**Q2 — Is the impact type actually in scope for this engagement?**
Check the program's/client's explicit exclusion list before proceeding. `REJECT` if the impact type is explicitly excluded.

**Q3 — Is the affected asset actually in scope?**
A finding on a third-party-hosted component the target merely integrates with (an identity provider, a payment processor) is generally not the target's bug to fix. `REJECT` if the asset itself is out of scope, regardless of technical merit.

**Q4 — Does exploitation require unrealistic privileges?**
"An already-privileged admin can do X" is almost never a valid finding on its own — if the exploit path requires an attacker to already have the access they're supposedly gaining, it's not a real escalation. `REJECT` if the required starting privilege makes the "escalation" circular.

**Q5 — Is this already known/accepted behavior?**
Check public disclosure history and documentation before assuming novelty. `REJECT` if the behavior is documented as intentional or has already been acknowledged/rejected previously.

**Q6 — Can you prove impact beyond "technically possible"?**
This is the one question where a "no" answer downgrades severity rather than killing the finding: something real but only provably "technically possible" (rather than concretely demonstrated with a working PoC) is still worth reporting — just at a lower severity than a fully proven exploit chain. `DOWNGRADE`, don't reject, when this is the only failing question.

**Q7 — Is this on a known-invalid list?**
Certain finding types are so routinely rejected industry-wide that they should be screened out early unless a genuine escalation chain elevates them: missing security headers alone, GraphQL introspection alone, banner disclosure without a matching CVE, clickjacking on a non-sensitive page, self-XSS, open redirect alone, SSRF confirmed only via a DNS callback with no further data access, rate-limiting gaps on non-critical forms. `REJECT` unless a documented chain elevates the finding past this baseline.

## A Related Discipline: The Layer-Ordering Trap

A request that returns a validation error on malformed input does **not** prove authentication/authorization ran first. Many stacks put input parsing/sanitization ahead of the auth middleware in their request pipeline, so a malformed-body probe (`{` instead of valid JSON) can produce a validation error even against a fully-protected endpoint — this looks like "the auth bypass worked" but actually just means the parser rejected the request before it ever reached the auth check. Retest with a **minimal but well-formed** body (`{}`) — only a well-formed-body response tells you where the auth layer actually sits relative to input validation.

## Applying the Gate

For each candidate finding, work through Q1-Q7 in order and stop at the first REJECT (except Q6, which never stops the sequence on its own — note the downgrade and continue). Record your reasoning for each question in `validation_notes` so a human reviewer can see exactly why a finding passed or failed the gate, not just the final verdict.

## Output Format

Findings that pass the gate carry a `gate_verdict` of `PASS` or `PASS_DOWNGRADED` (if only Q6 failed); findings that fail carry `REJECTED` and should generally not be included in the final findings list, but may be retained internally with the rejection reason for audit purposes if your orchestration explicitly asks for that.

```json
[
    {
        "title": "IDOR in invoice download endpoint",
        "severity": "HIGH",
        "gate_verdict": "PASS",
        "validation_notes": "Q1: confirmed with a real GET request swapping invoice_id between two test accounts. Q2-Q5: in scope, not previously known. Q6: proven — retrieved a second account's actual invoice PDF, not just a status-code difference. Q7: not on the known-invalid list.",
        "description": "...",
        "location": "...",
        "evidence": "...",
        "remediation": "..."
    }
]
```
