"""kanit CLI.

    kanit demo --scan                     # run the whole proof end to end
    kanit run --target URL --scenario idor --attacker alice --victim bob
    kanit verify --file kanit.json        # re-run and prove reproducibility
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .demo_app import serve
from .evidence import Report
from .scenarios import ScenarioError, get_scenario, scan_idor

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def _print_report(report: Report, show_unverified: bool = True) -> None:
    data = report.to_dict()
    summary = data["summary"]
    print("KANIT  %s  %s" % (data["scenario"], data["target"]))
    print("-" * 68)
    if data["findings"]:
        print("VERIFIED (%d)" % summary["verified"])
        for finding in data["findings"]:
            print("  [%s] %s" % (finding["severity"], finding["id"]))
            print("        %s" % finding["title"])
            print("        proof: %s" % finding["assertion"])
            response = finding["evidence"]["attack"]["response"]
            print(
                "        evidence: HTTP %s, body sha256 %s"
                % (response["status"], response["body_sha256"][:16])
            )
    else:
        print("VERIFIED (0) — nothing proven, so nothing claimed")

    if show_unverified and data["unverified_claims"]:
        print("REJECTED (%d) — claims that could not be proven are not findings" % summary["unverified"])
        for claim in data["unverified_claims"]:
            print("  %s  %s" % (claim["id"], claim["title"]))
            for reason in claim["rejected_because"]:
                print("        - %s" % reason)

    print("-" * 68)
    print(
        "score %d/100   verified %d   unverified %d"
        % (summary["score"], summary["verified"], summary["unverified"])
    )


def _cmd_run(args) -> int:
    scanner = get_scenario(args.scenario)
    report = scanner(
        args.target,
        attacker=args.attacker,
        victim=args.victim,
        timeout=args.timeout,
    )
    if args.out:
        report.save(args.out)
        print("wrote %s" % args.out)
    _print_report(report, show_unverified=not args.quiet)
    if args.fail_on_findings and report.findings:
        return EXIT_FINDINGS
    return EXIT_OK


def _cmd_verify(args) -> int:
    with open(args.file, "r", encoding="utf-8") as handle:
        stored = json.load(handle)
    scenario = stored.get("scenario", "idor")
    options = stored.get("options", {}) or {}
    target = args.target or stored.get("target")
    if not target:
        print("error: no target in %s and none given with --target" % args.file, file=sys.stderr)
        return EXIT_ERROR

    scanner = get_scenario(scenario)
    report = scanner(
        target,
        attacker=options.get("attacker", args.attacker),
        victim=options.get("victim", args.victim),
        timeout=args.timeout,
    )
    before = sorted(f["id"] for f in stored.get("findings", []))
    after = sorted(f.claim.claim_id for f in report.findings)
    print("stored verified findings: %s" % (before or "none"))
    print("new run verified findings: %s" % (after or "none"))
    if before == after:
        print("REPRODUCED: verdict matches the stored report")
        return EXIT_OK
    print("MISMATCH: the stored verdict is not reproducible on this target", file=sys.stderr)
    return EXIT_FINDINGS


def _cmd_demo(args) -> int:
    if not args.scan:
        server, _, url = serve(args.port, args.mode)
        print("kanit demo app [%s] listening on %s" % (args.mode, url))
        print("users: alice, bob (has a secret), carol")
        print("press Ctrl+C to stop")
        try:
            while True:
                server.handle_request()
        except KeyboardInterrupt:
            return EXIT_OK

    print("=" * 68)
    print("kanit demo: the same scanner against a vulnerable app and a patched one")
    print("=" * 68)

    failures = 0
    for mode in ("vulnerable", "secure"):
        server, _, url = serve(0, mode)
        try:
            report = scan_idor(url)
        finally:
            server.shutdown()
            server.server_close()
        print()
        print("target mode: %s (%s)" % (mode, url))
        _print_report(report, show_unverified=args.verbose)
        expected = 1 if mode == "vulnerable" else 0
        if len(report.findings) != expected:
            failures += 1
            print("!! expected %d verified finding(s) in %s mode" % (expected, mode))

    print()
    if failures:
        print("demo FAILED: %d unexpected result(s)" % failures, file=sys.stderr)
        return EXIT_FINDINGS
    print("demo PASSED: proven finding in vulnerable mode, no invented finding in secure mode")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kanit",
        description="Evidence-first security findings for AI agents: no working proof, no finding.",
    )
    parser.add_argument("--version", action="version", version="kanit " + __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="scan a target and write a kanit.json report")
    run.add_argument("--target", required=True, help="base URL, e.g. http://127.0.0.1:8765")
    run.add_argument("--scenario", default="idor", help="scenario to run (default: idor)")
    run.add_argument("--attacker", default="alice", help="attacker account you control")
    run.add_argument("--victim", default="bob", help="victim account you control")
    run.add_argument("--timeout", type=float, default=5.0)
    run.add_argument("--out", default="kanit.json", help="report path")
    run.add_argument("--quiet", action="store_true", help="hide rejected claims")
    run.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="exit 1 when verified findings exist (useful in CI)",
    )
    run.set_defaults(func=_cmd_run)

    verify = sub.add_parser("verify", help="re-run a stored report and check reproducibility")
    verify.add_argument("--file", default="kanit.json")
    verify.add_argument("--target", default=None)
    verify.add_argument("--attacker", default="alice")
    verify.add_argument("--victim", default="bob")
    verify.add_argument("--timeout", type=float, default=5.0)
    verify.set_defaults(func=_cmd_verify)

    demo = sub.add_parser("demo", help="start the demo app, or run the full proof with --scan")
    demo.add_argument("--mode", choices=("vulnerable", "secure"), default="vulnerable")
    demo.add_argument("--port", type=int, default=8765)
    demo.add_argument("--scan", action="store_true", help="scan both modes and exit")
    demo.add_argument("--verbose", action="store_true", help="show rejected claims in demo")
    demo.set_defaults(func=_cmd_demo)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ScenarioError, OSError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
