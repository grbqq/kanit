---
name: kanit
description: Evidence-first security audit for web apps and JSON APIs. Use when asked to audit, pentest, or security-review a target, or to check whether an agent-reported vulnerability is real. Runs kanit, reports only findings the verifier proved with a replayable request/response, and refuses to write claims it cannot reproduce. Requires two accounts on the target (attacker + victim).
---

# kanit — no working proof, no finding

You are auditing a target. The only acceptable output is a set of **verified**
findings produced by the `kanit` CLI. Your own reading of the code is useful for
choosing what to test — it is **not** evidence.

## Rules

1. **Never write a finding from reading code alone.** If you suspect a bug, turn
   it into a test. If you cannot test it, say "unverified hypothesis" and stop.
2. **Only findings with `"verified": true` in `kanit.json` may be reported.**
   Anything under `unverified_claims` is not a finding — quote its
   `rejected_because` reasons instead of re-asserting the claim.
3. **No hedged language for verified items.** Use "the target returns X to
   session A" with the evidence, not "likely vulnerable".
4. **Never inflate severity.** Severity comes from the report.
5. **After a fix, re-run and show the new report.** Remediation is only proven by
   the same test turning from `verified: true` to `verified: false`.
6. **Do not publish reports** containing production data without redacting the
   evidence excerpts.

## Procedure

```bash
# 1. Scope: confirm the target and that you have two accounts you control.
kanit run --target <BASE_URL> --scenario idor \
  --attacker <account-a> --victim <account-b> --out kanit.json

# 2. Read the report. Summarize only:
#    - summary.verified / summary.unverified / summary.score
#    - each verified finding's id, title, assertion, evidence path + status
#    - each rejected claim's reason (as "not proven", never as a finding)

# 3. Reproducibility gate (mandatory before reporting):
kanit verify --file kanit.json
#    exit 0 -> verdict reproduced; report it
#    exit 1 -> mismatch; say so and do not report the finding

# 4. If the user fixes the issue, re-run step 1 and show the delta.
```

## Output format

```
Verified (n)
- [severity] ID — title
  proof: <assertion>
  evidence: <method> <path> -> HTTP <status>, body sha256 <hash>
  remediation: <one line>

Not proven (m)
- ID — reason it was rejected
```

If `summary.verified == 0`, say exactly: "No vulnerability was proven. The
target passed every probe." Do not add plausible-sounding findings to fill the
space.

## Environment

- `kanit` must be installed (`pipx install .` or run `python3 -m kanit` from the
  repo).
- The demo target (`kanit demo --scan`) is the reference for what a real proof
  looks like; use it to check your own reporting style.
