import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parent
HEADER = "timestamp,client,xid,event,address,lease_seconds"
POOL = ["--subnet", "192.0.2.0/24", "--pool-start", "192.0.2.10", "--pool-end", "192.0.2.30"]


def run(path, flags=POOL):
    return subprocess.run(
        [sys.executable, str(ROOT / "dhcp_triage.py"), str(path), *flags],
        text=True, capture_output=True, timeout=5
    )


class DhcpCliTests(unittest.TestCase):
    def rows(self, *lines):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "events.csv"
        path.write_text("\n".join([HEADER, *lines]) + "\n", encoding="utf-8")
        return path

    def test_demo_five_findings_and_no_false_end_of_log_alert(self):
        report = run(ROOT / "events.csv")
        self.assertEqual(report.returncode, 1, report.stderr)
        parsed = json.loads(report.stdout)
        self.assertEqual(parsed["events"], 12)
        self.assertEqual([r["code"] for r in parsed["findings"]], [
            "no_offer_observed", "overlapping_lease", "outside_pool", "server_nak", "no_reply_observed"
        ])
        self.assertNotIn("laptop-z", report.stdout)

    def test_exercise_release_clears_overlap(self):
        lines = (ROOT / "events.csv").read_text(encoding="utf-8").splitlines()
        path = self.rows(*lines[1:], "2026-12-14T10:00:15Z,laptop-a,a1,RELEASE,192.0.2.11,")
        report = run(path)
        self.assertEqual(report.returncode, 1, report.stderr)
        self.assertNotIn("overlapping_lease", report.stdout)
        self.assertIn("no_offer_observed", report.stdout)

    def test_lease_expiry_and_duplicate_rows(self):
        start = "2026-12-14T10:00:00Z,first,a,ACK,192.0.2.15,15"
        end = "2026-12-14T10:00:15Z,second,b,ACK,192.0.2.15,60"
        report = run(self.rows(end, start, start))
        self.assertEqual(report.returncode, 0, report.stderr)
        self.assertEqual(json.loads(report.stdout), {"events": 2, "findings": []})

    def test_renewal_ack_can_close_request_without_discover(self):
        report = run(self.rows(
            "2026-12-14T10:03:00Z,laptop,one,REQUEST,192.0.2.15,",
            "2026-12-14T10:04:01+00:00,laptop,one,ACK,192.0.2.15,15",
            "2026-12-14T10:07:01+00:00,laptop,two,ACK,192.0.2.15,15",
        ))
        self.assertEqual(report.returncode, 0, report.stderr)

    def test_reject_bad_record_with_line_number(self):
        report = run(self.rows("2026-12-14T10:00:00,first,a,DISCOVER,,"))
        self.assertEqual(report.returncode, 2)
        self.assertIn("line 2: timestamp requires a UTC offset", report.stderr)
        self.assertFalse(report.stdout)

    def test_reject_pool_including_network_address(self):
        flags = [s if s != "192.0.2.10" else "192.0.2.0" for s in POOL]
        report = run(self.rows(), flags)
        self.assertEqual(report.returncode, 2)
        self.assertIn("inside usable subnet addresses", report.stderr)


if __name__ == "__main__":
    unittest.main()
