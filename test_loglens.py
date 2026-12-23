"""Unit tests for LogLens. Run: python3 -m unittest test_loglens -v"""
import io
import json
import unittest
from contextlib import redirect_stdout
from datetime import datetime
from pathlib import Path

import loglens
from loglens import analyze, filter_entries, normalize_message, parse_line

HERE = Path(__file__).parent


class ParseLineTests(unittest.TestCase):
    def test_iso_space_format(self):
        e = parse_line("2026-12-23 09:15:01 INFO  Server started on port 8080")
        self.assertEqual(e.level, "INFO")
        self.assertEqual(e.message, "Server started on port 8080")
        self.assertEqual(e.timestamp, datetime(2026, 12, 23, 9, 15, 1))

    def test_iso_t_bracket_level(self):
        e = parse_line("2026-12-23T09:15:01.123Z [ERROR] Connection refused")
        self.assertEqual(e.level, "ERROR")
        self.assertEqual(e.message, "Connection refused")
        self.assertEqual(e.timestamp.hour, 9)

    def test_bracketed_timestamp_warn_alias(self):
        e = parse_line("[2026-12-23 09:15:01] WARNING: Disk usage at 91%")
        self.assertEqual(e.level, "WARNING")
        self.assertIn("Disk usage", e.message)

    def test_syslog_format(self):
        e = parse_line("Dec 23 09:15:01 myhost myapp[1234]: ERROR something broke")
        self.assertEqual(e.level, "ERROR")
        self.assertEqual(e.message, "something broke")
        self.assertEqual((e.timestamp.month, e.timestamp.day, e.timestamp.hour), (12, 23, 9))

    def test_time_only_debug(self):
        e = parse_line("09:15:01 DEBUG cache hit key=user:42")
        self.assertEqual(e.level, "DEBUG")
        self.assertEqual(e.timestamp.hour, 9)

    def test_level_only_no_timestamp(self):
        e = parse_line("ERROR: disk full")
        self.assertEqual(e.level, "ERROR")
        self.assertIsNone(e.timestamp)

    def test_json_line(self):
        e = parse_line('{"ts": "2026-12-23T09:15:01Z", "level": "error", "msg": "boom"}')
        self.assertEqual(e.level, "ERROR")
        self.assertEqual(e.message, "boom")
        self.assertEqual(e.timestamp.hour, 9)

    def test_json_epoch_ms(self):
        e = parse_line('{"timestamp": 1766534400000, "severity": "warn", "message": "slow"}')
        self.assertEqual(e.level, "WARNING")
        self.assertIsNotNone(e.timestamp)

    def test_garbage_returns_none(self):
        self.assertIsNone(parse_line("just some random text"))
        self.assertIsNone(parse_line(""))
        self.assertIsNone(parse_line("   "))


class NormalizeTests(unittest.TestCase):
    def test_numbers_and_ids_collapse(self):
        a = normalize_message("Failed order 9182 for user 'bob' from 10.0.0.5")
        b = normalize_message("Failed order 123 for user 'ana' from 192.168.1.9")
        self.assertEqual(a, b)

    def test_uuid_collapses(self):
        msg = normalize_message("request 550e8400-e29b-41d4-a716-446655440000 failed")
        self.assertIn("<uuid>", msg)


class AnalyzeTests(unittest.TestCase):
    def setUp(self):
        raw = [
            "2026-12-23 08:00:00 INFO boot",
            "2026-12-23 08:05:00 INFO ready",
            "2026-12-23 09:00:00 ERROR Timeout after 30000ms calling api",
            "2026-12-23 09:30:00 ERROR Timeout after 15000ms calling api",
            "2026-12-23 10:00:00 CRITICAL database down",
            "not a log line",
        ]
        self.entries = [e for e in (parse_line(l) for l in raw) if e]
        self.report = analyze(self.entries, total_lines=6, unparsed=1)

    def test_counts(self):
        self.assertEqual(self.report.parsed, 5)
        self.assertEqual(self.report.unparsed, 1)
        self.assertEqual(self.report.by_level["INFO"], 2)
        self.assertEqual(self.report.by_level["ERROR"], 2)
        self.assertEqual(self.report.by_hour[9], 2)

    def test_top_errors_grouped(self):
        top_msg, top_count = self.report.top_errors[0]
        self.assertEqual(top_count, 2)
        self.assertIn("Timeout after <n>ms", top_msg)

    def test_error_rate(self):
        self.assertEqual(self.report.error_rate, 60.0)  # 3 of 5

    def test_to_dict_shape(self):
        d = self.report.to_dict()
        self.assertEqual(d["by_level"]["CRITICAL"], 1)
        self.assertEqual(d["by_hour"]["08"], 2)
        self.assertTrue(d["first_seen"].startswith("2026-12-23 08:00"))
        json.dumps(d)  # must be JSON-serializable


class FilterTests(unittest.TestCase):
    def setUp(self):
        raw = [
            "2026-12-23 08:00:00 INFO boot complete",
            "2026-12-23 09:00:00 ERROR timeout calling api",
            "2026-12-23 10:00:00 ERROR disk full",
        ]
        self.entries = [parse_line(l) for l in raw]

    def test_level_filter(self):
        self.assertEqual(len(filter_entries(self.entries, level="error")), 2)

    def test_search_filter_case_insensitive(self):
        self.assertEqual(len(filter_entries(self.entries, search="TIMEOUT")), 1)

    def test_since_until(self):
        since = datetime(2026, 12, 23, 8, 30)
        until = datetime(2026, 12, 23, 9, 30)
        got = filter_entries(self.entries, since=since, until=until)
        self.assertEqual(len(got), 1)
        self.assertIn("timeout", got[0].message)


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = loglens.main(argv)
        return code, buf.getvalue()

    def test_cli_text_report_on_sample(self):
        code, out = self.run_cli([str(HERE / "sample.log")])
        self.assertEqual(code, 0)
        self.assertIn("LogLens report", out)
        self.assertIn("By level:", out)
        self.assertIn("Top error messages", out)

    def test_cli_json_output(self):
        code, out = self.run_cli([str(HERE / "sample.log"), "--json", "--top", "3"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertGreater(data["parsed"], 100)
        self.assertLessEqual(len(data["top_errors"]), 3)
        self.assertIn("ERROR", data["by_level"])

    def test_cli_missing_file(self):
        code, _ = self.run_cli([str(HERE / "nope.log")])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
