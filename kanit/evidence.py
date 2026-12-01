"""The evidence model: what turns a claim into a finding.

A claim only becomes a finding when ALL of these hold:

1. the attack request succeeds in the way the claim said it would;
2. replaying the same request produces the identical status and body hash
   (no flaky one-off responses);
3. a control request *without* credentials fails (the endpoint is not public);
4. the victim can read the same resource (the data really belongs to them);
5. the attacker's own resource does not contain the victim marker
   (the leak is cross-user, not the attacker's own data).

If any check fails, the claim is kept as an ``unverified_claim`` with the
reason attached and is excluded from the score. That is the whole product.
"""

from __future__ import annotations

import datetime
import json
from typing import Any, Callable, Dict, List, Optional

SEVERITY_WEIGHT = {"critical": 40, "high": 25, "medium": 12, "low": 5, "info": 0}
SCHEMA = "kanit/1"


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


class Claim:
    """A candidate finding: an assertion plus the calls needed to test it."""

    def __init__(
        self,
        claim_id: str,
        title: str,
        severity: str,
        scenario: str,
        assertion: str,
        attack: Callable[[], Any],
        control_anon: Callable[[], Any],
        control_owner: Callable[[], Any],
        own_resource: Optional[Callable[[], Any]] = None,
        marker: Optional[bytes] = None,
        expect_status: int = 200,
        remediation: str = "",
    ):
        self.claim_id = claim_id
        self.title = title
        self.severity = severity
        self.scenario = scenario
        self.assertion = assertion
        self.attack = attack
        self.control_anon = control_anon
        self.control_owner = control_owner
        self.own_resource = own_resource
        self.marker = marker
        self.expect_status = expect_status
        self.remediation = remediation


class Finding:
    def __init__(self, claim: Claim, evidence: Dict[str, Any]):
        self.claim = claim
        self.evidence = evidence

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.claim.claim_id,
            "title": self.claim.title,
            "severity": self.claim.severity,
            "scenario": self.claim.scenario,
            "verified": True,
            "assertion": self.claim.assertion,
            "evidence": self.evidence,
            "remediation": self.claim.remediation,
        }


class UnverifiedClaim:
    def __init__(self, claim: Claim, reasons: List[str], evidence: Dict[str, Any]):
        self.claim = claim
        self.reasons = reasons
        self.evidence = evidence

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.claim.claim_id,
            "title": self.claim.title,
            "severity": self.claim.severity,
            "scenario": self.claim.scenario,
            "verified": False,
            "assertion": self.claim.assertion,
            "rejected_because": self.reasons,
            "evidence": self.evidence,
        }


class Report:
    def __init__(self, target: str, scenario: str):
        self.target = target
        self.scenario = scenario
        self.started_at = _now()
        self.options: Dict[str, Any] = {}
        self.findings: List[Finding] = []
        self.unverified: List[UnverifiedClaim] = []

    # -- results ---------------------------------------------------------
    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def reject(self, claim: UnverifiedClaim) -> None:
        self.unverified.append(claim)

    @property
    def score(self) -> int:
        penalty = sum(SEVERITY_WEIGHT.get(f.claim.severity, 0) for f in self.findings)
        return max(0, 100 - penalty)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": SCHEMA,
            "target": self.target,
            "scenario": self.scenario,
            "options": self.options,
            "started_at": self.started_at,
            "finished_at": _now(),
            "summary": {
                "verified": len(self.findings),
                "unverified": len(self.unverified),
                "score": self.score,
            },
            "findings": [f.to_dict() for f in self.findings],
            "unverified_claims": [u.to_dict() for u in self.unverified],
        }

    def save(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(self.to_dict(), handle, indent=2, ensure_ascii=False)
            handle.write("\n")


def verify_claim(claim: Claim) -> Any:
    """Run the five checks. Returns Finding or UnverifiedClaim."""
    reasons: List[str] = []
    evidence: Dict[str, Any] = {"checks": {}}

    first = claim.attack()
    second = claim.attack()
    evidence["attack"] = first.evidence()
    evidence["checks"]["replay_identical"] = (
        first.status == second.status and first.body_sha256 == second.body_sha256
    )
    if not evidence["checks"]["replay_identical"]:
        reasons.append(
            "attack response is not deterministic (attempt 1: status %s, attempt 2: status %s)"
            % (first.status, second.status)
        )

    if first.status != claim.expect_status:
        reasons.append(
            "expected HTTP %s from the attack, got %s" % (claim.expect_status, first.status)
        )

    if claim.marker is not None and claim.marker not in first.body:
        reasons.append("expected victim marker is missing from the attack response")

    # Control 1: no credentials at all -> must not be readable.
    anon = claim.control_anon()
    evidence["control_anonymous"] = anon.evidence()
    anonymous_failed = anon.status in (401, 403)
    evidence["checks"]["auth_required"] = anonymous_failed
    if not anonymous_failed:
        reasons.append(
            "control without credentials returned HTTP %s; endpoint may be public, "
            "so this is not an authorization bypass" % anon.status
        )

    # Control 2: the victim's own session -> the data must belong to them.
    owner = claim.control_owner()
    evidence["control_owner"] = owner.evidence()
    owner_has_marker = claim.marker is not None and claim.marker in owner.body
    evidence["checks"]["victim_owns_resource"] = owner_has_marker
    if not owner_has_marker:
        reasons.append("victim session did not return the marker; resource ownership is unclear")

    # Control 3 (optional): the attacker's own record must not contain the marker.
    if claim.own_resource is not None:
        own = claim.own_resource()
        evidence["control_own_resource"] = own.evidence()
        leaked_into_own = claim.marker is not None and claim.marker in own.body
        evidence["checks"]["cross_user_leak"] = not leaked_into_own
        if leaked_into_own:
            reasons.append("attacker's own record contains the marker; not a cross-user leak")

    if reasons:
        return UnverifiedClaim(claim, reasons, evidence)
    return Finding(claim, evidence)
