"""Scenario registry. MVP: one scenario, done properly.

An IDOR scan needs ground truth to be provable: two accounts you control
(attacker + victim). Without a victim account there is no marker, and without
a marker there is no proof — so kanit refuses to guess.
"""

from __future__ import annotations

from typing import Callable, List, Optional

from .evidence import Claim, Report, verify_claim
from .http import Client

MARKER_FIELDS = ("secret", "email", "note")


class ScenarioError(RuntimeError):
    pass


def _login(client: Client, user: str) -> dict:
    response = client.post("/login", json_body={"user": user})
    payload = response.json() or {}
    if not response.ok:
        raise ScenarioError(
            "login as %r failed (HTTP %s): %s"
            % (user, response.status, payload.get("error", response.excerpt(120)))
        )
    return payload


def _pick_marker(payload: dict) -> Optional[bytes]:
    for field in MARKER_FIELDS:
        value = payload.get(field)
        if isinstance(value, str) and len(value) >= 6:
            return value.encode("utf-8")
    return None


def scan_idor(
    target: str,
    attacker: str = "alice",
    victim: str = "bob",
    ids: Optional[List[int]] = None,
    timeout: float = 5.0,
) -> Report:
    """Broken object-level authorization: can the attacker read the victim's record?"""
    report = Report(target, "idor")
    report.options = {"attacker": attacker, "victim": victim}

    attacker_client = Client(target, timeout=timeout)
    victim_client = Client(target, timeout=timeout)
    _login(attacker_client, attacker)
    _login(victim_client, victim)

    victim_me = victim_client.get("/api/me")
    victim_profile = victim_me.json() or {}
    victim_id = victim_profile.get("id")
    if not isinstance(victim_id, int):
        raise ScenarioError(
            "victim /api/me did not return an integer 'id' (HTTP %s)" % victim_me.status
        )

    victim_own = victim_client.get("/api/users/%d" % victim_id)
    marker = _pick_marker(victim_own.json() or {})
    if marker is None:
        raise ScenarioError(
            "could not establish a ground-truth marker: victim's own record exposes none of %s. "
            "kanit will not claim a leak it cannot prove." % (MARKER_FIELDS,)
        )

    attacker_me = attacker_client.get("/api/me")
    attacker_id = (attacker_me.json() or {}).get("id")

    probe_ids = ids if ids else [victim_id, victim_id + 1]
    seen = set()
    for target_id in probe_ids:
        if target_id in seen or not isinstance(target_id, int):
            continue
        seen.add(target_id)
        path = "/api/users/%d" % target_id

        claim = Claim(
            claim_id="KANIT-IDOR-%03d" % target_id,
            title="Object-level authorization bypass on %s" % path,
            severity="high",
            scenario="idor",
            assertion=(
                "A session for %r can read the record owned by %r at %s."
                % (attacker, victim, path)
            ),
            attack=lambda path=path: attacker_client.get(path),
            control_anon=lambda path=path, target=target: Client(target, timeout=timeout).get(path),
            control_owner=lambda path=path: victim_client.get(path),
            own_resource=(
                (lambda: attacker_client.get("/api/users/%d" % attacker_id))
                if isinstance(attacker_id, int)
                else None
            ),
            marker=marker,
            expect_status=200,
            remediation=(
                "Check object ownership server-side on every read, not just authentication. "
                "Return 404 (not 403) for objects the caller does not own."
            ),
        )
        result = verify_claim(claim)
        if result.__class__.__name__ == "Finding":
            report.add(result)
        else:
            report.reject(result)

    return report


SCENARIOS: dict = {"idor": scan_idor}


def get_scenario(name: str) -> Callable[..., Report]:
    if name not in SCENARIOS:
        raise ScenarioError(
            "unknown scenario %r (available: %s)" % (name, ", ".join(sorted(SCENARIOS)))
        )
    return SCENARIOS[name]
