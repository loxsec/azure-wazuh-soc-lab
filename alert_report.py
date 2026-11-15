#!/usr/bin/env python3
"""alert_report.py - summarise Wazuh alerts.json into TXT, JSON and CSV.

Run on wazuh01 (alerts.json is root-readable only):
  sudo python3 alert_report.py --since 2026-11-14T09:00:00 --until 2026-11-14T11:30:00 \
       --exclude-rules 86003 --output-dir ~/reports

Timestamps are UTC (Wazuh logs UTC; Lagos is UTC+1, so subtract 1 hour).
Severity bands match the Wazuh dashboard: Critical 15+, High 12-14, Medium 7-11, Low 0-6.
"""
import argparse
import csv
import gzip
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


def band(level):
    if level >= 15:
        return "Critical"
    if level >= 12:
        return "High"
    if level >= 7:
        return "Medium"
    return "Low"


def parse_ts(s):
    """Parse Wazuh '2026-11-13T05:02:29.851+0000' (or ISO) into aware UTC datetime."""
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(s, fmt).astimezone(timezone.utc)
        except (ValueError, TypeError):
            pass
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (ValueError, TypeError):
        return None


def get(d, *path, default=""):
    for p in path:
        if not isinstance(d, dict) or p not in d:
            return default
        d = d[p]
    return d


def normalise(raw):
    rule = raw.get("rule", {})
    data = raw.get("data", {}) if isinstance(raw.get("data"), dict) else {}
    win = get(data, "win", "eventdata", default={})
    try:
        level = int(rule.get("level", 0))
    except (TypeError, ValueError):
        level = 0
    mitre = get(rule, "mitre", "id", default=[])
    if isinstance(mitre, str):
        mitre = [mitre]
    return {
        "timestamp": raw.get("timestamp", ""),
        "agent": get(raw, "agent", "name", default="manager"),
        "rule_id": str(rule.get("id", "")),
        "level": level,
        "severity": band(level),
        "description": rule.get("description", ""),
        "srcip": data.get("srcip") or (win.get("ipAddress") if isinstance(win, dict) else "") or "",
        "user": data.get("dstuser") or data.get("srcuser")
        or (win.get("targetUserName") if isinstance(win, dict) else "") or "",
        "mitre": ";".join(mitre),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", nargs="+", default=["/var/ossec/logs/alerts/alerts.json"],
                    help="one or more alert files; .gz supported (Wazuh rotates alerts.json daily at 00:00 UTC)")
    ap.add_argument("--output-dir", default="./reports")
    ap.add_argument("--limit", type=int, default=10, help="rows in each top-N table")
    ap.add_argument("--since", help="UTC start, e.g. 2026-11-14T09:00:00")
    ap.add_argument("--until", help="UTC end")
    ap.add_argument("--exclude-rules", default="", help="comma-separated rule IDs to drop (e.g. 86003)")
    ap.add_argument("--min-level", type=int, default=0)
    a = ap.parse_args()

    since = parse_ts(a.since) if a.since else None
    until = parse_ts(a.until) if a.until else None
    if (a.since and not since) or (a.until and not until):
        sys.exit("error: could not parse --since/--until (use 2026-11-14T09:00:00)")
    excluded = {x.strip() for x in a.exclude_rules.split(",") if x.strip()}

    def opener(p):
        if p.endswith(".gz"):
            return gzip.open(p, "rt", encoding="utf-8", errors="replace")
        return open(p, encoding="utf-8", errors="replace")

    rows, malformed, out_of_window, excluded_n = [], 0, 0, 0
    for path in a.input:
        try:
            fh = opener(path)
        except PermissionError:
            sys.exit(f"error: cannot read {path} - run with sudo")
        except FileNotFoundError:
            sys.exit(f"error: {path} not found")
        with fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    raw = json.loads(line)
                except json.JSONDecodeError:
                    malformed += 1
                    continue
                if not isinstance(raw, dict):
                    malformed += 1
                    continue
                r = normalise(raw)
                ts = parse_ts(r["timestamp"])
                if (since or until) and ts is None:
                    out_of_window += 1
                    continue
                if (since and ts < since) or (until and ts > until):
                    out_of_window += 1
                    continue
                if r["rule_id"] in excluded:
                    excluded_n += 1
                    continue
                if r["level"] < a.min_level:
                    continue
                rows.append(r)

    sev = Counter(r["severity"] for r in rows)
    rules = Counter((r["rule_id"], r["level"], r["description"]) for r in rows)
    agents = Counter(r["agent"] for r in rows)
    ips = Counter(r["srcip"] for r in rows if r["srcip"])
    users = Counter(r["user"] for r in rows if r["user"])
    mitre = Counter(t for r in rows for t in r["mitre"].split(";") if t)

    summary = {
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "input": a.input,
        "window_utc": {"since": a.since, "until": a.until},
        "excluded_rule_ids": sorted(excluded),
        "total_alerts": len(rows),
        "skipped": {"malformed_lines": malformed, "outside_window": out_of_window, "excluded_rules": excluded_n},
        "severity": {k: sev.get(k, 0) for k in ("Critical", "High", "Medium", "Low")},
        "top_rules": [{"rule_id": k[0], "level": k[1], "description": k[2], "count": c}
                      for k, c in rules.most_common(a.limit)],
        "top_agents": agents.most_common(a.limit),
        "top_source_ips": ips.most_common(a.limit),
        "top_users": users.most_common(a.limit),
        "mitre_techniques": mitre.most_common(a.limit),
    }

    out = Path(a.output_dir).expanduser()
    out.mkdir(parents=True, exist_ok=True)

    (out / "report.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    with open(out / "alerts_normalised.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()) if rows else
                           ["timestamp", "agent", "rule_id", "level", "severity", "description", "srcip", "user", "mitre"])
        w.writeheader()
        w.writerows(rows)

    L = []
    L.append("WAZUH ALERT REPORT")
    L.append(f"Generated (UTC): {summary['generated_utc']}")
    L.append(f"Window (UTC): {a.since or 'start'} -> {a.until or 'end'}")
    L.append(f"Excluded rules: {', '.join(sorted(excluded)) or 'none'}")
    L.append(f"Skipped: {malformed} malformed, {out_of_window} outside window, {excluded_n} excluded-rule")
    L.append("")
    L.append(f"Total alerts: {len(rows)}")
    for k in ("Critical", "High", "Medium", "Low"):
        L.append(f"  {k:<9}{sev.get(k, 0)}")

    def table(title, items):
        L.append("")
        L.append(title)
        if not items:
            L.append("  (none)")
        for it in items:
            L.append("  " + it)

    table("Top rules:", [f"{c:>6}  rule {k[0]} (L{k[1]})  {k[2]}" for k, c in rules.most_common(a.limit)])
    table("Alerts per agent:", [f"{c:>6}  {k}" for k, c in agents.most_common(a.limit)])
    table("Top source IPs:", [f"{c:>6}  {k}" for k, c in ips.most_common(a.limit)])
    table("Top users:", [f"{c:>6}  {k}" for k, c in users.most_common(a.limit)])
    table("MITRE ATT&CK techniques:", [f"{c:>6}  {k}" for k, c in mitre.most_common(a.limit)])
    text = "\n".join(L) + "\n"
    (out / "report.txt").write_text(text, encoding="utf-8")
    print(text)
    print(f"Wrote report.txt, report.json, alerts_normalised.csv to {out}")


if __name__ == "__main__":
    main()
