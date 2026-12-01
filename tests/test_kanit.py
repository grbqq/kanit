import json
import os
import tempfile
import unittest

from kanit.cli import main
from kanit.demo_app import serve
from kanit.evidence import Claim, verify_claim
from kanit.http import Client
from kanit.scenarios import ScenarioError, get_scenario, scan_idor


class DemoServerTestCase(unittest.TestCase):
    mode = "vulnerable"

    def setUp(self):
        self.server, _, self.url = serve(0, self.mode)
        self.addCleanup(self._stop)

    def _stop(self):
        self.server.shutdown()
        self.server.server_close()


class VulnerableModeTests(DemoServerTestCase):
    mode = "vulnerable"

    def test_finds_exactly_one_verified_idor(self):
        report = scan_idor(self.url)
        ids = [f.claim.claim_id for f in report.findings]
        self.assertEqual(ids, ["KANIT-IDOR-002"])
        self.assertEqual(report.score, 75)

    def test_rejected_claims_are_kept_but_not_counted(self):
        report = scan_idor(self.url)
        self.assertTrue(report.unverified, "a claim without ground truth must be recorded")
        for claim in report.unverified:
            self.assertTrue(claim.reasons)
            self.assertFalse(claim.to_dict()["verified"])

    def test_evidence_is_replayable_and_redacted(self):
        report = scan_idor(self.url)
        payload = json.dumps(report.to_dict())
        finding = report.findings[0].to_dict()
        request = finding["evidence"]["attack"]["request"]
        self.assertEqual(request["method"], "GET")
        self.assertEqual(request["path"], "/api/users/2")
        self.assertTrue(request["headers"]["Cookie"].startswith("sha256:"))
        self.assertNotIn("session=", payload)
        self.assertEqual(finding["evidence"]["checks"]["replay_identical"], True)
        self.assertEqual(finding["evidence"]["checks"]["auth_required"], True)
        self.assertEqual(finding["evidence"]["checks"]["victim_owns_resource"], True)

    def test_marker_is_present_in_proof(self):
        report = scan_idor(self.url)
        finding = report.findings[0]
        self.assertIn(b"BOB-PRIVATE-NOTE-7f3a", finding.evidence["attack"]["response"]["excerpt"].encode())


class SecureModeTests(DemoServerTestCase):
    mode = "secure"

    def test_reports_zero_findings_when_patched(self):
        report = scan_idor(self.url)
        self.assertEqual(report.findings, [])
        self.assertEqual(report.score, 100)

    def test_does_not_invent_findings(self):
        report = scan_idor(self.url)
        for claim in report.unverified:
            self.assertIn("403", " ".join(claim.reasons))


class VerificationGateTests(unittest.TestCase):
    def test_claim_without_deterministic_replay_is_rejected(self):
        from kanit.http import Response

        counter = {"n": 0}

        def flaky():
            counter["n"] += 1
            body = b"data-%d" % counter["n"]
            return Response(200, "OK", {}, body, {"method": "GET", "path": "/x", "headers": {}, "body_sha256": ""})

        claim = Claim(
            claim_id="T-1",
            title="flaky",
            severity="high",
            scenario="test",
            assertion="flaky",
            attack=flaky,
            control_anon=lambda: Response(401, "Unauthorized", {}, b"", {"method": "GET", "path": "/x", "headers": {}, "body_sha256": ""}),
            control_owner=flaky,
            marker=b"data",
        )
        result = verify_claim(claim)
        self.assertFalse(result.to_dict()["verified"])
        self.assertIn("not deterministic", " ".join(result.reasons))


class CliTests(unittest.TestCase):
    def test_demo_scan_passes_end_to_end(self):
        self.assertEqual(main(["demo", "--scan"]), 0)

    def test_run_and_verify_roundtrip(self):
        server, _, url = serve(0, "vulnerable")
        try:
            with tempfile.TemporaryDirectory() as tmp:
                report_path = os.path.join(tmp, "kanit.json")
                code = main(["run", "--target", url, "--out", report_path, "--quiet"])
                self.assertEqual(code, 0)
                with open(report_path, encoding="utf-8") as handle:
                    stored = json.load(handle)
                self.assertEqual(stored["schema"], "kanit/1")
                self.assertEqual(stored["summary"]["verified"], 1)
                self.assertEqual(main(["verify", "--file", report_path, "--target", url]), 0)
        finally:
            server.shutdown()
            server.server_close()

    def test_verify_detects_mismatch(self):
        vuln, _, vuln_url = serve(0, "vulnerable")
        secure, _, secure_url = serve(0, "secure")
        try:
            with tempfile.TemporaryDirectory() as tmp:
                report_path = os.path.join(tmp, "kanit.json")
                main(["run", "--target", vuln_url, "--out", report_path, "--quiet"])
                code = main(["verify", "--file", report_path, "--target", secure_url])
                self.assertEqual(code, 1)
        finally:
            for server in (vuln, secure):
                server.shutdown()
                server.server_close()

    def test_unknown_scenario_is_an_error(self):
        with self.assertRaises(ScenarioError):
            get_scenario("nope")


if __name__ == "__main__":
    unittest.main()
