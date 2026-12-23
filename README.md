# LogLens — Log File Analyzer

A dependency-free Python CLI that turns a messy log file into answers: how many errors, when they happened, and which ones keep repeating. It auto-detects the format of each line, so mixed-format logs (plain text + JSON lines in the same file) just work.

## Usage

```bash
python3 loglens.py sample.log                 # text report
python3 loglens.py sample.log --json          # machine-readable JSON
python3 loglens.py app.log --level ERROR      # only errors
python3 loglens.py app.log --search timeout   # only lines mentioning "timeout"
python3 loglens.py app.log --since "2026-12-23 08:00" --until "2026-12-23 12:00"
python3 loglens.py app.log --top 5            # top 5 repeated errors
cat app.log | python3 loglens.py -            # read from stdin
```

Example output:

```
LogLens report — sample.log
============================
Lines: 135 total · 135 parsed · 0 unparsed
Period: 2026-12-22 06:01:47 → 2026-12-23 22:54:43
Error rate: 13.33% of parsed lines

By level:
  DEBUG          6  █
  INFO          92  ████████████████████
  WARNING       19  ████
  ERROR         18  ████

By hour:
  06:00      5  ████████
  ...

Top error messages (numbers/ids normalized):
     8×  Connection to database refused (attempt <n>)
     7×  Timeout after <n>ms calling payment-service
```

## Features

- **Format auto-detection per line:** ISO timestamps (`2026-12-23 09:15:01 INFO …`, `…T09:15:01Z [ERROR] …`), bracketed timestamps, syslog (`Dec 23 09:15:01 host app[pid]: …`), time-only lines, level-only lines, and JSON lines (`{"ts": …, "level": …, "msg": …}`, epoch s/ms supported)
- **Level normalization:** `WARN`→`WARNING`, `ERR`→`ERROR`, case-insensitive
- **Smart error grouping:** numbers, IPs, UUIDs, hex and quoted strings are normalized (`order 9182` and `order 123` count as the same error), so “top errors” reflects real repetition, not unique ids
- **Stats:** counts by level with bars, activity by hour, error rate, first/last timestamps, parsed vs unparsed lines
- **Filters:** `--level`, `--search`, `--since`, `--until` combine freely
- **JSON output** for piping into other tools
- **Zero dependencies:** Python 3.10+ standard library only

## Tests

```bash
python3 -m unittest test_loglens -v
```

21 tests cover every supported format, message normalization/grouping, analysis math, filters, and the CLI end-to-end (text, JSON, missing file).

## Files

| File | What |
|---|---|
| `loglens.py` | The tool (~330 lines, stdlib only) |
| `test_loglens.py` | Unit tests |
| `sample.log` | 135-line fictional sample mixing 3 formats over 2 days |

---

Built by [Vinicius Ribeiro Siqueira](https://github.com/viihproprey) — programmer, TypeScript/React/Electron & Python, English C1. All sample data is fictional.
