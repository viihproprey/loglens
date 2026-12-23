#!/usr/bin/env python3
"""LogLens — dependency-free log file analyzer.

Parses common log formats, then reports:
  * total / parsed / unparsed line counts
  * counts by severity level (DEBUG, INFO, WARNING, ERROR, CRITICAL, ...)
  * activity by hour of day
  * top repeated error messages (numbers/ids normalized so variants group)
  * first/last timestamps and error rate

Usage:
    python3 loglens.py app.log
    python3 loglens.py app.log --json
    python3 loglens.py app.log --level ERROR --search timeout
    python3 loglens.py app.log --top 5 --since "2026-12-23 08:00"

Supported line shapes (auto-detected per line):
    2026-12-23 09:15:01 INFO  Server started on port 8080
    2026-12-23T09:15:01.123Z [ERROR] Connection refused
    [2026-12-23 09:15:01] WARNING: Disk usage at 91%
    Dec 23 09:15:01 myhost myapp[1234]: ERROR something broke   (syslog-ish)
    09:15:01 DEBUG cache hit key=user:42
    {"ts": "2026-12-23T09:15:01Z", "level": "error", "msg": "boom"}  (JSON lines)
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

LEVELS = ["TRACE", "DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL", "FATAL"]
LEVEL_ALIASES = {"WARN": "WARNING", "ERR": "ERROR", "CRIT": "CRITICAL"}

_ISO = r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
_TIME = r"\d{2}:\d{2}:\d{2}(?:[.,]\d+)?"
_LEVEL = r"(TRACE|DEBUG|INFO|WARN(?:ING)?|ERR(?:OR)?|CRIT(?:ICAL)?|FATAL)"

PATTERNS = [
    # 2026-12-23T09:15:01Z [ERROR] message  /  2026-12-23 09:15:01 ERROR message
    re.compile(rf"^\[?(?P<ts>{_ISO})\]?\s*[\[\(]?(?P<level>{_LEVEL})[\]\)]?\s*[:\-]?\s*(?P<msg>.*)$", re.I),
    # Dec 23 09:15:01 host app[pid]: ERROR message   (also without level)
    re.compile(rf"^(?P<ts>[A-Z][a-z]{{2}}\s+\d{{1,2}}\s+{_TIME})\s+\S+\s+\S+?(?:\[\d+\])?:\s*(?:(?P<level>{_LEVEL})\s*[:\-]?\s*)?(?P<msg>.*)$", re.I),
    # 09:15:01 DEBUG message
    re.compile(rf"^\[?(?P<ts>{_TIME})\]?\s*[\[\(]?(?P<level>{_LEVEL})[\]\)]?\s*[:\-]?\s*(?P<msg>.*)$", re.I),
    # ERROR: message   (no timestamp)
    re.compile(rf"^[\[\(]?(?P<level>{_LEVEL})[\]\)]?\s*[:\-]\s*(?P<msg>.*)$", re.I),
]


@dataclass
class Entry:
    raw: str
    message: str
    level: str = "UNKNOWN"
    timestamp: datetime | None = None


@dataclass
class Report:
    total_lines: int = 0
    parsed: int = 0
    by_level: Counter = field(default_factory=Counter)
    by_hour: Counter = field(default_factory=Counter)
    top_errors: list = field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None
    unparsed: int = 0

    @property
    def error_rate(self) -> float:
        errors = sum(self.by_level.get(l, 0) for l in ("ERROR", "CRITICAL", "FATAL"))
        return round(100.0 * errors / self.parsed, 2) if self.parsed else 0.0

    def to_dict(self) -> dict:
        return {
            "total_lines": self.total_lines,
            "parsed": self.parsed,
            "unparsed": self.unparsed,
            "by_level": {lvl: self.by_level.get(lvl, 0) for lvl in LEVELS + ["UNKNOWN"]
                         if self.by_level.get(lvl, 0)},
            "by_hour": {f"{h:02d}": self.by_hour.get(h, 0) for h in range(24) if self.by_hour.get(h)},
            "error_rate_percent": self.error_rate,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "top_errors": [{"message": m, "count": c} for m, c in self.top_errors],
        }


def normalize_level(raw: str | None) -> str:
    if not raw:
        return "UNKNOWN"
    lvl = raw.upper()
    return LEVEL_ALIASES.get(lvl, lvl)


def parse_timestamp(raw: str | None) -> datetime | None:
    if not raw:
        return None
    text = raw.strip().replace(",", ".")
    # ISO-ish
    iso = text.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is not None:  # normalize to naive UTC so stamps compare
            from datetime import timezone
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S",
                "%b %d %H:%M:%S", "%H:%M:%S.%f", "%H:%M:%S"):
        try:
            dt = datetime.strptime(text, fmt)
            if fmt.startswith("%b"):  # syslog has no year: assume current year
                dt = dt.replace(year=datetime.now().year)
            if fmt.startswith("%H"):  # time only: anchor to today
                today = datetime.now().date()
                dt = dt.replace(year=today.year, month=today.month, day=today.day)
            return dt
        except ValueError:
            continue
    return None


def parse_json_line(line: str) -> Entry | None:
    try:
        obj = json.loads(line)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(obj, dict):
        return None
    msg = obj.get("msg") or obj.get("message") or obj.get("event") or ""
    level = normalize_level(str(obj.get("level") or obj.get("severity") or ""))
    ts_raw = obj.get("ts") or obj.get("timestamp") or obj.get("time") or obj.get("datetime")
    ts = None
    if isinstance(ts_raw, (int, float)):
        ts = datetime.fromtimestamp(ts_raw / 1000 if ts_raw > 1e12 else ts_raw)
    elif isinstance(ts_raw, str):
        ts = parse_timestamp(ts_raw)
    return Entry(raw=line, message=str(msg), level=level, timestamp=ts)


def parse_line(line: str) -> Entry | None:
    """Parse one log line; return None if it matches no known shape."""
    text = line.rstrip("\n").strip()
    if not text:
        return None
    if text.startswith("{"):
        entry = parse_json_line(text)
        if entry is not None:
            return entry
    for pattern in PATTERNS:
        m = pattern.match(text)
        if m:
            groups = m.groupdict()
            return Entry(
                raw=text,
                message=(groups.get("msg") or "").strip(),
                level=normalize_level(groups.get("level")),
                timestamp=parse_timestamp(groups.get("ts")),
            )
    return None


def normalize_message(msg: str) -> str:
    """Collapse variable parts so repeated errors group together."""
    msg = re.sub(r"\b[0-9a-f]{8}-[0-9a-f-]{27,}\b", "<uuid>", msg, flags=re.I)
    msg = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<ip>", msg)
    msg = re.sub(r"0x[0-9a-f]+\b", "<hex>", msg, flags=re.I)
    msg = re.sub(r"\d+(?:\.\d+)?", "<n>", msg)  # also catches 30000ms, 91%, etc.
    msg = re.sub(r"'[^']*'", "'<s>'", msg)
    msg = re.sub(r'"[^"]*"', '"<s>"', msg)
    return msg.strip()


def analyze(entries: list[Entry], total_lines: int, top: int = 10, unparsed: int = 0) -> Report:
    report = Report(total_lines=total_lines, parsed=len(entries), unparsed=unparsed)
    error_messages: Counter = Counter()
    stamps: list[datetime] = []
    for e in entries:
        report.by_level[e.level] += 1
        if e.timestamp is not None:
            report.by_hour[e.timestamp.hour] += 1
            stamps.append(e.timestamp)
        if e.level in ("ERROR", "CRITICAL", "FATAL") and e.message:
            error_messages[normalize_message(e.message)] += 1
    report.top_errors = error_messages.most_common(top)
    if stamps:
        report.first_seen = min(stamps).isoformat(sep=" ")
        report.last_seen = max(stamps).isoformat(sep=" ")
    return report


def filter_entries(entries, level=None, search=None, since=None, until=None):
    out = []
    needle = search.lower() if search else None
    for e in entries:
        if level and e.level != normalize_level(level):
            continue
        if needle and needle not in e.raw.lower():
            continue
        if since and (e.timestamp is None or e.timestamp.replace(tzinfo=None) < since):
            continue
        if until and (e.timestamp is None or e.timestamp.replace(tzinfo=None) > until):
            continue
        out.append(e)
    return out


def render_text(report: Report, source: str) -> str:
    lines = [f"LogLens report — {source}", "=" * (17 + len(source))]
    lines.append(f"Lines: {report.total_lines} total · {report.parsed} parsed · {report.unparsed} unparsed")
    if report.first_seen:
        lines.append(f"Period: {report.first_seen} → {report.last_seen}")
    lines.append(f"Error rate: {report.error_rate}% of parsed lines")
    lines.append("")
    lines.append("By level:")
    for lvl in LEVELS + ["UNKNOWN"]:
        count = report.by_level.get(lvl, 0)
        if count:
            bar = "█" * max(1, round(30 * count / max(report.parsed, 1)))
            lines.append(f"  {lvl:<9} {count:>6}  {bar}")
    if report.by_hour:
        lines.append("")
        lines.append("By hour:")
        peak = max(report.by_hour.values())
        for h in range(24):
            count = report.by_hour.get(h, 0)
            if count:
                lines.append(f"  {h:02d}:00 {count:>6}  {'█' * max(1, round(30 * count / peak))}")
    if report.top_errors:
        lines.append("")
        lines.append("Top error messages (numbers/ids normalized):")
        for msg, count in report.top_errors:
            lines.append(f"  {count:>4}×  {msg}")
    return "\n".join(lines)


def parse_bound(text: str) -> datetime:
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    raise argparse.ArgumentTypeError(f"expected 'YYYY-MM-DD[ HH:MM]', got {text!r}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="loglens", description="Analyze a log file: levels, hours, top errors.")
    parser.add_argument("file", help="path to the log file (use - for stdin)")
    parser.add_argument("--json", action="store_true", help="output JSON instead of text")
    parser.add_argument("--level", help="only count entries of this level (e.g. ERROR)")
    parser.add_argument("--search", help="only count entries containing this text (case-insensitive)")
    parser.add_argument("--since", type=parse_bound, help="only entries at/after 'YYYY-MM-DD HH:MM'")
    parser.add_argument("--until", type=parse_bound, help="only entries at/before 'YYYY-MM-DD HH:MM'")
    parser.add_argument("--top", type=int, default=10, help="how many top error messages to show (default 10)")
    args = parser.parse_args(argv)

    if args.file == "-":
        raw_lines = sys.stdin.readlines()
        source = "stdin"
    else:
        path = Path(args.file)
        if not path.is_file():
            print(f"loglens: file not found: {path}", file=sys.stderr)
            return 2
        raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        source = str(path)

    entries = [e for e in (parse_line(l) for l in raw_lines) if e is not None]
    total = len([l for l in raw_lines if l.strip()])
    unparsed = total - len(entries)
    entries = filter_entries(entries, level=args.level, search=args.search,
                             since=args.since, until=args.until)
    report = analyze(entries, total_lines=total, top=max(0, args.top), unparsed=unparsed)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(render_text(report, source))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
