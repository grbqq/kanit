# kanit

[![ci](https://github.com/grbqq/kanit/actions/workflows/ci.yml/badge.svg)](https://github.com/grbqq/kanit/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/grbqq/kanit?color=blue)](https://github.com/grbqq/kanit/releases)
[![license: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Evidence-first security findings for AI agents. No working proof, no finding.**

AI agents hallucinate vulnerabilities. They read a handler, "see" a missing
authorization check, and report a critical bug that does not exist — or miss the
real one and report something plausible instead. A human then spends an hour
triaging fiction.

`kanit` changes the unit of output. An agent does not get to *claim* a finding;
it has to produce a request/response pair that kanit can replay, that is
deterministic, and that differs from a legitimate control request. Claims that
fail any check stay in `unverified_claims` and are **never counted**.

```
$ kanit demo --scan
target mode: vulnerable
  VERIFIED (1)
    [high] KANIT-IDOR-002  Object-level authorization bypass on /api/users/2
  score 75/100

target mode: secure
  VERIFIED (0) — nothing proven, so nothing claimed
  score 100/100

demo PASSED
```

## Why this exists

Every other "AI pentester" answers the question *"what might be wrong?"*.
kanit answers *"what did you actually prove?"* — and refuses to answer when the
answer is "nothing".

That matters more as agents get pointed at your codebase: an agent that invents
a critical finding now costs you a triage cycle; at CI scale it costs you trust
in the whole tool.

## Install

```bash
pip install kanit-sec   # PyPI name: kanit-sec -> command: kanit
kanit demo --scan
```

`kanit` is already taken on PyPI by an unrelated kanban tool, so the
distribution is `kanit-sec`; the console command stays `kanit`.

## Quickstart

```bash
git clone https://github.com/grbqq/kanit
cd kanit

# 1. watch the whole proof run against a real app (vulnerable + patched)
python3 -m kanit demo --scan --verbose

# 2. scan a target you own, with two accounts you control
python3 -m kanit run --target http://127.0.0.1:8765 --scenario idor \
    --attacker alice --victim bob --out kanit.json

# 3. prove the verdict is reproducible (fails if the target changed)
python3 -m kanit verify --file kanit.json
```

Zero dependencies. Python 3.9+.

## What kanit requires before it says "verified"

A claim becomes a finding only if **all five** checks pass:

| # | Check | What it rules out |
|---|---|---|
| 1 | Attack succeeds exactly as claimed | wrong status / endpoint |
| 2 | Attack replayed twice → identical status **and** body hash | flaky, one-off responses |
| 3 | Same request **without credentials** → 401/403 | public endpoint, not an authz bug |
| 4 | Victim's own session returns the same data | data does not belong to the victim |
| 5 | Attacker's own record does **not** contain the victim marker | self-read, not a cross-user leak |

Anything that fails lands in `unverified_claims` with the exact reason attached.
The score only counts verified findings.

## The report

`kanit.json` is the deliverable — a machine-readable, replayable proof:

```json
{
  "schema": "kanit/1",
  "summary": {"verified": 1, "unverified": 1, "score": 75},
  "findings": [{
    "id": "KANIT-IDOR-002",
    "severity": "high",
    "verified": true,
    "evidence": {
      "attack": {"request": {"method": "GET", "path": "/api/users/2"},
                 "response": {"status": 200, "body_sha256": "fd7df337…"}},
      "checks": {"replay_identical": true, "auth_required": true,
                 "victim_owns_resource": true, "cross_user_leak": true}
    }
  }]
}
```

Cookies and tokens are never stored raw — only `sha256:` fingerprints, so a
report can be shared without leaking the session it used.

## Use it from an agent

`SKILL.md` is a drop-in skill for Claude Code, Codex or DeepSeek Harness:

> Run kanit, report only what it verified, and treat every rejection as a
> reason not to write that finding.

The skill contains the guardrails that make agent audits trustworthy:
no "likely" wording, no severity inflation, and a mandatory re-run after the fix
to prove remediation.

## Limits (honest)

- One scenario today: **IDOR / broken object-level authorization** on JSON APIs.
- Requires two accounts you control on the target (that is what makes proof possible).
- No crawling, no auth-bypass discovery: kanit verifies hypotheses, it does not
  guess them.
- Reports contain target response excerpts (that is the evidence). Do not commit
  reports from production systems.

## Roadmap

- [ ] SSRF, mass assignment, forced browsing scenarios
- [ ] `kanit verify --strict` CI gate for agent-generated findings
- [ ] HTML report + GitHub Action
- [ ] Agent self-deception test: does the agent's own report survive a replay?

MIT licensed.
