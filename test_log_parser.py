import unittest
from datetime import date

from log_parser import find_findings, read_attempts

TODAY = date(2026, 12, 30)


def line(time, result="Failed", ip="192.0.2.10"):
    """Build one made-up log line."""
    return f"{time} server sshd[1]: {result} password for root from {ip} port 22 ssh2"


def analyse(lines):
    return find_findings(read_attempts(lines, TODAY))


FIVE_FAILURES = [line(f"Dec 28 10:0{minute}:00") for minute in range(5)]


class AnalyserTests(unittest.TestCase):
    def test_five_failures_give_medium_alert(self):
        findings = analyse(FIVE_FAILURES)
        self.assertEqual(findings[0]["severity"], "MEDIUM")
        self.assertEqual(findings[0]["failures"], 5)

    def test_four_failures_give_no_alert(self):
        self.assertEqual(analyse(FIVE_FAILURES[:4]), [])

    def test_slow_failures_give_no_alert(self):
        slow = [line(f"Dec 28 1{hour}:00:00") for hour in range(5)]
        self.assertEqual(analyse(slow), [])

    def test_success_after_failures_is_high(self):
        lines = FIVE_FAILURES + [line("Dec 28 10:05:00", "Accepted")]
        self.assertEqual(analyse(lines)[0]["severity"], "HIGH")

    def test_each_ip_is_counted_separately(self):
        other = line("Dec 28 10:04:00", ip="203.0.113.5")
        self.assertEqual(analyse(FIVE_FAILURES[:4] + [other]), [])

    def test_new_year_rollover(self):
        lines = [line("Dec 31 23:58:00"), line("Dec 31 23:59:00"),
                 line("Jan  1 00:00:00"), line("Jan  1 00:01:00"),
                 line("Jan  1 00:02:00")]
        # Read on 2 January, so the December lines belong to the year before.
        findings = find_findings(read_attempts(lines, date(2027, 1, 2)))
        self.assertEqual(findings[0]["first_failure"], "2026-12-31T23:58:00")
        self.assertEqual(findings[0]["last_failure"], "2027-01-01T00:02:00")


if __name__ == "__main__":
    unittest.main()