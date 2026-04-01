#!/usr/bin/env python3
"""
macos_log_timeline.py
Collects macOS Unified Log events across six security-relevant categories
and renders them as a self-contained HTML timeline report.

Usage:
  Live collection (run on target Mac):
    sudo python3 macos_log_timeline.py --live [--hours 24] [--output timeline.html]

  From .logarchive:
    python3 macos_log_timeline.py --archive /path/to/system.logarchive [--output timeline.html]

  From pre-collected JSON (log show --style json > dump.json):
    python3 macos_log_timeline.py --json /path/to/dump.json [--output timeline.html]

  From multiple JSON files:
    python3 macos_log_timeline.py --json proc.json auth.json net.json [--output timeline.html]

Requirements: Python 3.8+, macOS (for --live/--archive modes)
"""

import argparse
import json
import os
import re
import subprocess
import sys
import html as html_module
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Optional

# ─── Category definitions ────────────────────────────────────────────────────

CATEGORIES = {
    "process": {
        "label": "Process",
        "color": "#7c6af7",
        "predicate": (
            '(process == "launchd" AND messageType >= 16) OR '
            'process == "launchctl" OR '
            '(sender == "kernel" AND messageType >= 16)'
        ),
    },
    "auth": {
        "label": "Auth / Logon",
        "color": "#f05d5d",
        "predicate": (
            'subsystem == "com.apple.authd" OR '
            'subsystem == "com.apple.opendirectory" OR '
            'process == "login" OR process == "sshd" OR '
            'process == "screensaver" OR '
            'eventMessage CONTAINS[c] "authentication failed"'
        ),
    },
    "network": {
        "label": "Network",
        'color': "#3bc9c9",
        "predicate": (
            'process == "socketfilterfw" OR '
            'subsystem == "com.apple.networkextension" OR '
            '(subsystem == "com.apple.network" AND messageType == 16) OR '
            '(subsystem == "com.apple.network" AND messageType == 17)'
        ),
    },
    "applaunch": {
        "label": "App Launch",
        "color": "#f5a623",
        "predicate": (
            '(subsystem == "com.apple.runningboard" AND messageType >= 16) OR '
            '(subsystem == "com.apple.launchservices" AND messageType >= 16) OR '
            '(subsystem == "com.apple.runningboard" AND eventMessage CONTAINS[c] "Terminated")'
        ),
    },
    "sudo": {
        "label": "Sudo / Privesc",
        "color": "#ff6b35",
        "predicate": (
            'process == "sudo" OR process == "su" OR '
            'process == "osascript" OR '
            '(eventMessage CONTAINS "TTY=" AND eventMessage CONTAINS "COMMAND=")'
        ),
    },
    "appfirewall": {
        "label": "App Firewall",
        "color": "#4caf8a",
        "predicate": (
            'process == "socketfilterfw" OR '
            'subsystem == "com.apple.alf"'
        ),
    },
}

# Time range for --live mode
DEFAULT_HOURS = 24
DEFAULT_TIMEOUT = 300  # seconds per category query
DEFAULT_MAX_EVENTS = 50000  # cap total events to keep HTML usable

# ─── Log collection ───────────────────────────────────────────────────────────

def run_log_show(predicate: str, source: Optional[str], hours: int, category: str, timeout: int = DEFAULT_TIMEOUT, log_levels: list[str] = None) -> list[dict]:
    """Run `log show` for a given predicate and return parsed JSON entries."""
    cmd = ["log", "show", "--style", "json"]
    if log_levels:
        cmd.extend(log_levels)

    if source:
        cmd += ["--archive", source]
    else:
        start_dt = datetime.now(timezone.utc) - timedelta(hours=hours)
        cmd += ["--start", start_dt.strftime("%Y-%m-%d %H:%M:%S")]

    cmd += ["--predicate", predicate]

    print(f"  [{category}] Running: {' '.join(cmd[:4])} ... --predicate '{predicate[:60]}...'")

    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout
        )
        if result.returncode != 0 and result.returncode != 1:
            print(f"  [{category}] Warning: exit {result.returncode}: {result.stderr[:200]}")

        raw = result.stdout.strip()
        if not raw:
            return []

        # log show wraps output in a JSON array
        try:
            entries = json.loads(raw)
            if isinstance(entries, list):
                return entries
        except json.JSONDecodeError:
            # Sometimes log show emits NDJSON lines instead
            entries = []
            for line in raw.splitlines():
                line = line.strip()
                if line.startswith("{"):
                    try:
                        entries.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
            return entries

    except subprocess.TimeoutExpired:
        print(f"  [{category}] Timed out after {timeout}s — try reducing --hours or increasing --timeout")
    except FileNotFoundError:
        print("  ERROR: `log` binary not found. This tool requires macOS.")
        sys.exit(1)

    return []


def _collect_category(cat_id: str, predicate: str, source: Optional[str], hours: int, timeout: int, log_levels: list[str] = None) -> list[dict]:
    """Collect events for a single category (used as thread target)."""
    raw = run_log_show(predicate, source, hours, cat_id, timeout=timeout, log_levels=log_levels)
    for e in raw:
        e["_category"] = cat_id
    print(f"  [{cat_id}] → {len(raw):,} events")
    return raw


def collect_live(hours: int, timeout: int = DEFAULT_TIMEOUT, log_levels: list[str] = None) -> list[dict]:
    print(f"\n[+] Live collection — last {hours} hours (parallel, {timeout}s timeout per category)")
    events = []
    with ThreadPoolExecutor(max_workers=len(CATEGORIES)) as pool:
        futures = {
            pool.submit(_collect_category, cat_id, cat["predicate"], None, hours, timeout, log_levels): cat_id
            for cat_id, cat in CATEGORIES.items()
        }
        for fut in as_completed(futures):
            events.extend(fut.result())
    return events


def collect_archive(archive_path: str, timeout: int = DEFAULT_TIMEOUT, log_levels: list[str] = None) -> list[dict]:
    print(f"\n[+] Archive collection — {archive_path} (parallel, {timeout}s timeout per category)")
    if not os.path.exists(archive_path):
        print(f"  ERROR: archive not found: {archive_path}")
        sys.exit(1)
    events = []
    with ThreadPoolExecutor(max_workers=len(CATEGORIES)) as pool:
        futures = {
            pool.submit(_collect_category, cat_id, cat["predicate"], archive_path, 0, timeout, log_levels): cat_id
            for cat_id, cat in CATEGORIES.items()
        }
        for fut in as_completed(futures):
            events.extend(fut.result())
    return events


def load_json_files(paths: list[str]) -> list[dict]:
    print(f"\n[+] Loading JSON input from {len(paths)} file(s)")
    events = []
    for path in paths:
        print(f"  Reading {path}")
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                for e in data:
                    if "_category" not in e:
                        e["_category"] = categorise_event(e)
                events.extend(data)
            else:
                print(f"  Warning: expected list, got {type(data)}")
        except Exception as ex:
            print(f"  Warning: could not parse {path}: {ex}")
    return events


# ─── Categorisation (for pre-collected JSON without _category) ────────────────

def categorise_event(e: dict) -> str:
    subsystem = e.get("subsystem", "") or ""
    process = e.get("processImagePath", "") or e.get("sender", "") or ""
    msg = e.get("eventMessage", "") or ""

    process = os.path.basename(process).lower()

    if process in ("sudo", "su"):
        return "sudo"
    if process in ("sshd", "login", "screensaver"):
        return "auth"
    if process == "socketfilterfw":
        return "appfirewall"
    if "authd" in subsystem or "opendirectory" in subsystem:
        return "auth"
    if "runningboard" in subsystem or "launchservices" in subsystem or "coreservices" in subsystem:
        return "applaunch"
    if "network" in subsystem or "networkextension" in subsystem:
        return "network"
    if "kernel" in subsystem or "launchd" in subsystem:
        return "process"
    if "alf" in subsystem:
        return "appfirewall"

    # Keyword fallback
    msg_l = msg.lower()
    if any(k in msg_l for k in ("authenticated", "authentication", "logon", "login")):
        return "auth"
    if "tty=" in msg_l and "command=" in msg_l:
        return "sudo"
    if any(k in msg_l for k in ("launched", "terminated", "exec")):
        return "applaunch"
    if any(k in msg_l for k in ("connection", "socket", "deny", "allow")):
        return "network"

    return "process"


# ─── Normalisation ────────────────────────────────────────────────────────────

def normalise(raw_events: list[dict]) -> list[dict]:
    """Normalise heterogeneous log entries into a consistent schema."""
    print(f"\n[+] Normalising {len(raw_events)} raw events")
    out = []
    seen = set()

    for e in raw_events:
        ts_str = e.get("timestamp", "") or e.get("traceID", "") or ""
        msg = (e.get("eventMessage") or "").strip()

        if not ts_str or not msg:
            continue

        # Dedup on (timestamp, message)
        key = (ts_str, msg[:80])
        if key in seen:
            continue
        seen.add(key)

        # Parse timestamp — log show uses "2024-11-01 12:34:56.789012+0000"
        ts_dt = None
        for fmt in (
            "%Y-%m-%d %H:%M:%S.%f%z",
            "%Y-%m-%d %H:%M:%S%z",
            "%Y-%m-%dT%H:%M:%S.%f%z",
            "%Y-%m-%dT%H:%M:%S%z",
        ):
            try:
                ts_dt = datetime.strptime(ts_str, fmt)
                break
            except ValueError:
                pass

        if ts_dt is None:
            continue

        process_path = e.get("processImagePath") or e.get("sender") or ""
        process_name = os.path.basename(process_path) if process_path else (e.get("process") or "")
        pid = e.get("processID") or e.get("pid") or ""
        subsystem = e.get("subsystem") or ""
        category = e.get("category") or ""
        cat_id = e.get("_category") or categorise_event(e)

        # Severity mapping
        level_raw = str(e.get("messageType") or e.get("level") or "Default").lower()
        if level_raw in ("fault", "error", "critical"):
            severity = "high"
        elif level_raw in ("warning",):
            severity = "medium"
        else:
            severity = "low"

        out.append({
            "ts": ts_dt.isoformat(),
            "ts_display": ts_dt.strftime("%Y-%m-%d %H:%M:%S"),
            "ts_ms": int(ts_dt.timestamp() * 1000),
            "category": cat_id,
            "severity": severity,
            "process": process_name,
            "pid": str(pid),
            "subsystem": subsystem,
            "log_category": category,
            "message": msg,
            "raw_level": level_raw,
        })

    out.sort(key=lambda x: x["ts_ms"])
    print(f"    → {len(out)} unique events after normalisation")
    return out


# ─── HTML generation ──────────────────────────────────────────────────────────

def build_html(events: list[dict], source_desc: str, generated_at: str) -> str:
    events_json = json.dumps(events, ensure_ascii=False)
    cats_json = json.dumps({k: {"label": v["label"], "color": v["color"]} for k, v in CATEGORIES.items()})

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>macOS Unified Log Timeline</title>
<style>
@import url('data:text/css,');

:root {{
  --bg:        #0d0f14;
  --bg2:       #13161e;
  --bg3:       #1a1e28;
  --bg4:       #21263a;
  --border:    #2a2f42;
  --border2:   #353c55;
  --text:      #c8cdd8;
  --text2:     #7b8299;
  --text3:     #4e5470;
  --accent:    #5b6ef5;
  --mono:      'JetBrains Mono', 'Fira Code', 'Cascadia Code', 'Consolas', monospace;
  --sans:      'IBM Plex Sans', 'SF Pro Display', system-ui, sans-serif;

  --c-process:     #7c6af7;
  --c-auth:        #f05d5d;
  --c-network:     #3bc9c9;
  --c-applaunch:   #f5a623;
  --c-sudo:        #ff6b35;
  --c-appfirewall: #4caf8a;
}}

*, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}

body {{
  font-family: var(--sans);
  background: var(--bg);
  color: var(--text);
  font-size: 13px;
  line-height: 1.5;
  min-height: 100vh;
}}

/* ── Header ── */
header {{
  background: var(--bg2);
  border-bottom: 1px solid var(--border);
  padding: 18px 28px 14px;
  position: sticky;
  top: 0;
  z-index: 100;
}}

.header-top {{
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
}}

.brand {{
  display: flex;
  align-items: center;
  gap: 10px;
}}

.brand-icon {{
  width: 28px;
  height: 28px;
  background: var(--accent);
  border-radius: 6px;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 15px;
  flex-shrink: 0;
}}

.brand-text h1 {{
  font-family: var(--mono);
  font-size: 13px;
  font-weight: 600;
  color: #fff;
  letter-spacing: 0.04em;
}}

.brand-text p {{
  font-size: 11px;
  color: var(--text2);
  margin-top: 1px;
}}

.meta {{
  text-align: right;
  font-family: var(--mono);
  font-size: 10px;
  color: var(--text3);
  line-height: 1.7;
}}

/* ── Stats bar ── */
.stats-bar {{
  display: flex;
  gap: 8px;
  margin-top: 12px;
  flex-wrap: wrap;
}}

.stat-pill {{
  display: flex;
  align-items: center;
  gap: 6px;
  background: var(--bg3);
  border: 1px solid var(--border);
  border-radius: 20px;
  padding: 3px 10px 3px 7px;
  font-family: var(--mono);
  font-size: 11px;
  cursor: pointer;
  transition: border-color 0.15s, background 0.15s;
  user-select: none;
}}

.stat-pill:hover {{ background: var(--bg4); border-color: var(--border2); }}
.stat-pill.active {{ border-color: var(--pill-color); background: color-mix(in srgb, var(--pill-color) 12%, var(--bg3)); }}

.stat-dot {{
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--pill-color);
  flex-shrink: 0;
}}

.stat-count {{
  color: #fff;
  font-weight: 600;
}}

.stat-label {{ color: var(--text2); }}

.total-pill {{
  background: var(--bg3);
  border: 1px solid var(--border);
  border-radius: 20px;
  padding: 3px 10px;
  font-family: var(--mono);
  font-size: 11px;
  color: var(--text2);
}}

.total-pill span {{ color: #fff; font-weight: 600; }}

/* ── Controls ── */
.controls {{
  background: var(--bg2);
  border-bottom: 1px solid var(--border);
  padding: 10px 28px;
  display: flex;
  gap: 10px;
  align-items: center;
  flex-wrap: wrap;
}}

.search-wrap {{
  position: relative;
  flex: 1;
  min-width: 200px;
  max-width: 360px;
}}

.search-wrap svg {{
  position: absolute;
  left: 9px;
  top: 50%;
  transform: translateY(-50%);
  color: var(--text3);
  pointer-events: none;
}}

#search {{
  width: 100%;
  background: var(--bg3);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 6px 10px 6px 30px;
  font-family: var(--mono);
  font-size: 12px;
  color: var(--text);
  outline: none;
  transition: border-color 0.15s;
}}

#search:focus {{ border-color: var(--accent); }}
#search::placeholder {{ color: var(--text3); }}

.ctrl-group {{
  display: flex;
  gap: 6px;
  align-items: center;
  flex-wrap: wrap;
}}

.ctrl-label {{
  font-size: 11px;
  color: var(--text3);
  font-family: var(--mono);
}}

select {{
  background: var(--bg3);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 5px 8px;
  font-family: var(--mono);
  font-size: 11px;
  color: var(--text);
  outline: none;
  cursor: pointer;
}}

select:focus {{ border-color: var(--accent); }}

.btn {{
  background: var(--bg3);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 5px 12px;
  font-family: var(--mono);
  font-size: 11px;
  color: var(--text2);
  cursor: pointer;
  transition: all 0.15s;
}}

.btn:hover {{ color: var(--text); border-color: var(--border2); background: var(--bg4); }}
.btn.primary {{ border-color: var(--accent); color: var(--accent); }}
.btn.primary:hover {{ background: color-mix(in srgb, var(--accent) 15%, var(--bg3)); }}

/* ── Main layout ── */
.main {{
  padding: 20px 28px;
  max-width: 1400px;
}}

/* ── Result info ── */
.result-info {{
  font-family: var(--mono);
  font-size: 11px;
  color: var(--text3);
  margin-bottom: 12px;
  display: flex;
  justify-content: space-between;
  align-items: center;
}}

/* ── Timeline ── */
.timeline {{
  position: relative;
}}

.timeline-track {{
  position: absolute;
  left: 3px;
  top: 0;
  bottom: 0;
  width: 1px;
  background: var(--border);
}}

.event-row {{
  display: flex;
  gap: 0;
  margin-bottom: 1px;
  position: relative;
}}

.event-node {{
  flex-shrink: 0;
  width: 20px;
  display: flex;
  align-items: flex-start;
  padding-top: 11px;
  position: relative;
  z-index: 1;
}}

.event-dot {{
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--dot-color);
  border: 1px solid var(--bg);
  flex-shrink: 0;
  margin-left: 0;
  box-shadow: 0 0 0 2px color-mix(in srgb, var(--dot-color) 25%, transparent);
}}

.event-card {{
  flex: 1;
  background: var(--bg2);
  border: 1px solid var(--border);
  border-radius: 7px;
  padding: 8px 12px;
  cursor: pointer;
  transition: border-color 0.12s, background 0.12s;
  min-width: 0;
}}

.event-card:hover {{
  background: var(--bg3);
  border-color: var(--border2);
}}

.event-card.expanded {{
  border-color: var(--dot-color);
  background: var(--bg3);
}}

.event-header {{
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}}

.event-ts {{
  font-family: var(--mono);
  font-size: 10px;
  color: var(--text3);
  flex-shrink: 0;
  min-width: 136px;
}}

.event-badge {{
  font-family: var(--mono);
  font-size: 9px;
  font-weight: 600;
  padding: 1px 6px;
  border-radius: 3px;
  background: color-mix(in srgb, var(--badge-color) 18%, var(--bg4));
  color: var(--badge-color);
  border: 1px solid color-mix(in srgb, var(--badge-color) 35%, transparent);
  letter-spacing: 0.06em;
  text-transform: uppercase;
  flex-shrink: 0;
}}

.event-proc {{
  font-family: var(--mono);
  font-size: 11px;
  color: #7fabd8;
  flex-shrink: 0;
}}

.event-pid {{
  font-family: var(--mono);
  font-size: 10px;
  color: var(--text3);
  flex-shrink: 0;
}}

.severity-dot {{
  width: 5px;
  height: 5px;
  border-radius: 50%;
  flex-shrink: 0;
  margin-left: auto;
}}

.sev-high {{ background: #f05d5d; }}
.sev-medium {{ background: #f5a623; }}
.sev-low {{ background: var(--text3); }}

.event-msg {{
  font-family: var(--mono);
  font-size: 11px;
  color: var(--text);
  margin-top: 5px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}}

.event-detail {{
  display: none;
  margin-top: 10px;
  border-top: 1px solid var(--border);
  padding-top: 10px;
}}

.event-card.expanded .event-detail {{ display: block; }}

.detail-grid {{
  display: grid;
  grid-template-columns: 120px 1fr;
  gap: 3px 12px;
  font-family: var(--mono);
  font-size: 11px;
}}

.detail-key {{ color: var(--text3); }}
.detail-val {{ color: var(--text); word-break: break-all; }}

.detail-msg {{
  margin-top: 8px;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 5px;
  padding: 8px 10px;
  font-family: var(--mono);
  font-size: 11px;
  color: #a8d0a0;
  white-space: pre-wrap;
  word-break: break-all;
  max-height: 200px;
  overflow-y: auto;
}}

/* ── Empty state ── */
.empty-state {{
  text-align: center;
  padding: 60px 20px;
  font-family: var(--mono);
  color: var(--text3);
}}

.empty-state .big {{ font-size: 32px; margin-bottom: 12px; }}

/* ── Footer ── */
footer {{
  border-top: 1px solid var(--border);
  padding: 14px 28px;
  font-family: var(--mono);
  font-size: 10px;
  color: var(--text3);
  display: flex;
  justify-content: space-between;
  margin-top: 40px;
}}

/* ── Scrollbar ── */
::-webkit-scrollbar {{ width: 6px; height: 6px; }}
::-webkit-scrollbar-track {{ background: var(--bg2); }}
::-webkit-scrollbar-thumb {{ background: var(--border2); border-radius: 3px; }}

/* ── Print ── */
@media print {{
  header {{ position: static; }}
  .controls {{ display: none; }}
  .event-card {{ break-inside: avoid; cursor: default; }}
  .event-detail {{ display: block !important; }}
  body {{ background: #fff; color: #111; }}
  :root {{
    --bg: #fff; --bg2: #f8f8f8; --bg3: #f0f0f0; --bg4: #e8e8e8;
    --border: #ddd; --border2: #ccc;
    --text: #111; --text2: #444; --text3: #888;
  }}
}}
</style>
</head>
<body>

<header>
  <div class="header-top">
    <div class="brand">
      <div class="brand-icon">⬡</div>
      <div class="brand-text">
        <h1>macOS Unified Log — Security Timeline</h1>
        <p id="source-desc">{html_module.escape(source_desc)}</p>
      </div>
    </div>
    <div class="meta">
      <div>Generated: {html_module.escape(generated_at)}</div>
      <div id="range-display">—</div>
    </div>
  </div>
  <div class="stats-bar" id="stats-bar">
    <div class="total-pill">Total: <span id="total-count">0</span></div>
  </div>
</header>

<div class="controls">
  <div class="search-wrap">
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
      <circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/>
    </svg>
    <input type="text" id="search" placeholder="Filter by message, process, subsystem…" autocomplete="off">
  </div>

  <div class="ctrl-group">
    <span class="ctrl-label">severity</span>
    <select id="sev-filter">
      <option value="all">all</option>
      <option value="high">high</option>
      <option value="medium">medium</option>
      <option value="low">low</option>
    </select>
  </div>

  <div class="ctrl-group">
    <span class="ctrl-label">sort</span>
    <select id="sort-order">
      <option value="asc">oldest first</option>
      <option value="desc">newest first</option>
    </select>
  </div>

  <div class="ctrl-group">
    <span class="ctrl-label">limit</span>
    <select id="limit-select">
      <option value="200">200</option>
      <option value="500">500</option>
      <option value="1000">1000</option>
      <option value="0">all</option>
    </select>
  </div>

  <button class="btn primary" onclick="window.print()">⎙ Print / Export PDF</button>
  <button class="btn" onclick="clearFilters()">Reset filters</button>
</div>

<div class="main">
  <div class="result-info">
    <span id="result-count">Loading…</span>
    <span id="time-range-info"></span>
  </div>
  <div class="timeline" id="timeline">
    <div class="timeline-track"></div>
    <div id="events-container"></div>
  </div>
  <div class="empty-state" id="empty-state" style="display:none">
    <div class="big">◌</div>
    <div>No events match the current filters</div>
  </div>
</div>

<footer>
  <span>macos_log_timeline · github.com/your-org/macos-log-timeline</span>
  <span>macOS Unified Log — com.apple.kernel · com.apple.authd · com.apple.launchd · com.apple.network · com.apple.runningboard</span>
</footer>

<script>
const ALL_EVENTS = {events_json};
const CATEGORIES = {cats_json};

let activeCategories = new Set(Object.keys(CATEGORIES));
let searchQuery = '';
let sevFilter = 'all';
let sortOrder = 'asc';
let limitCount = 200;

// ── Build stats bar ──────────────────────────────────────────────────────────
function buildStatsBar() {{
  const bar = document.getElementById('stats-bar');
  const counts = {{}};
  for (const e of ALL_EVENTS) counts[e.category] = (counts[e.category] || 0) + 1;

  document.getElementById('total-count').textContent = ALL_EVENTS.length.toLocaleString();

  for (const [catId, cat] of Object.entries(CATEGORIES)) {{
    const pill = document.createElement('div');
    pill.className = 'stat-pill active';
    pill.style.setProperty('--pill-color', cat.color);
    pill.dataset.cat = catId;
    pill.innerHTML = `<div class="stat-dot"></div><span class="stat-count">${{(counts[catId] || 0).toLocaleString()}}</span><span class="stat-label">&nbsp;${{cat.label}}</span>`;
    pill.addEventListener('click', () => toggleCategory(catId, pill));
    bar.appendChild(pill);
  }}
}}

function toggleCategory(catId, pill) {{
  if (activeCategories.has(catId)) {{
    activeCategories.delete(catId);
    pill.classList.remove('active');
  }} else {{
    activeCategories.add(catId);
    pill.classList.add('active');
  }}
  render();
}}

// ── Filter + render ───────────────────────────────────────────────────────────
function getFiltered() {{
  let events = ALL_EVENTS.filter(e => {{
    if (!activeCategories.has(e.category)) return false;
    if (sevFilter !== 'all' && e.severity !== sevFilter) return false;
    if (searchQuery) {{
      const q = searchQuery.toLowerCase();
      return e.message.toLowerCase().includes(q) ||
             (e.process||'').toLowerCase().includes(q) ||
             (e.subsystem||'').toLowerCase().includes(q) ||
             (e.pid||'').includes(q);
    }}
    return true;
  }});

  events = events.slice().sort((a, b) =>
    sortOrder === 'asc' ? a.ts_ms - b.ts_ms : b.ts_ms - a.ts_ms
  );

  if (limitCount > 0) events = events.slice(0, limitCount);
  return events;
}}

function render() {{
  const events = getFiltered();
  const container = document.getElementById('events-container');
  const empty = document.getElementById('empty-state');
  const resultCount = document.getElementById('result-count');
  const timeRange = document.getElementById('time-range-info');

  container.innerHTML = '';

  if (events.length === 0) {{
    empty.style.display = 'block';
    resultCount.textContent = '0 events';
    return;
  }}
  empty.style.display = 'none';
  resultCount.textContent = `${{events.length.toLocaleString()}} event${{events.length !== 1 ? 's' : ''}}`;

  if (events.length >= 2) {{
    timeRange.textContent = `${{events[0].ts_display}} → ${{events[events.length-1].ts_display}}`;
  }}

  // Set overall range display
  if (ALL_EVENTS.length >= 2) {{
    const sorted = ALL_EVENTS.slice().sort((a,b) => a.ts_ms - b.ts_ms);
    document.getElementById('range-display').textContent =
      sorted[0].ts_display + ' → ' + sorted[sorted.length-1].ts_display;
  }}

  const frag = document.createDocumentFragment();

  for (const e of events) {{
    const cat = CATEGORIES[e.category] || {{ label: e.category, color: '#888' }};
    const color = cat.color;

    const row = document.createElement('div');
    row.className = 'event-row';

    const node = document.createElement('div');
    node.className = 'event-node';
    node.innerHTML = `<div class="event-dot" style="--dot-color:${{color}}"></div>`;

    const card = document.createElement('div');
    card.className = 'event-card';
    card.style.setProperty('--dot-color', color);

    const sevClass = e.severity === 'high' ? 'sev-high' : e.severity === 'medium' ? 'sev-medium' : 'sev-low';
    const procStr = e.process ? `<span class="event-proc">${{esc(e.process)}}</span>` : '';
    const pidStr  = e.pid     ? `<span class="event-pid">[${{esc(e.pid)}}]</span>` : '';

    card.innerHTML = `
      <div class="event-header">
        <span class="event-ts">${{esc(e.ts_display)}}</span>
        <span class="event-badge" style="--badge-color:${{color}}">${{esc(cat.label)}}</span>
        ${{procStr}}
        ${{pidStr}}
        <span class="severity-dot ${{sevClass}}" title="severity: ${{e.severity}}"></span>
      </div>
      <div class="event-msg">${{esc(e.message)}}</div>
      <div class="event-detail">
        <div class="detail-grid">
          <span class="detail-key">timestamp</span><span class="detail-val">${{esc(e.ts)}}</span>
          <span class="detail-key">category</span><span class="detail-val">${{esc(cat.label)}} (${{esc(e.category)}})</span>
          <span class="detail-key">severity</span><span class="detail-val">${{esc(e.severity)}} (${{esc(e.raw_level)}})</span>
          <span class="detail-key">process</span><span class="detail-val">${{esc(e.process || '—')}}</span>
          <span class="detail-key">pid</span><span class="detail-val">${{esc(e.pid || '—')}}</span>
          <span class="detail-key">subsystem</span><span class="detail-val">${{esc(e.subsystem || '—')}}</span>
          <span class="detail-key">log category</span><span class="detail-val">${{esc(e.log_category || '—')}}</span>
        </div>
        <div class="detail-msg">${{esc(e.message)}}</div>
      </div>
    `;

    card.addEventListener('click', () => card.classList.toggle('expanded'));

    row.appendChild(node);
    row.appendChild(card);
    frag.appendChild(row);
  }}

  container.appendChild(frag);
}}

function esc(s) {{
  if (!s) return '';
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}}

function clearFilters() {{
  document.getElementById('search').value = '';
  document.getElementById('sev-filter').value = 'all';
  document.getElementById('sort-order').value = 'asc';
  document.getElementById('limit-select').value = '200';
  searchQuery = '';
  sevFilter = 'all';
  sortOrder = 'asc';
  limitCount = 200;
  activeCategories = new Set(Object.keys(CATEGORIES));
  document.querySelectorAll('.stat-pill').forEach(p => p.classList.add('active'));
  render();
}}

// ── Event listeners ───────────────────────────────────────────────────────────
let searchTimer;
document.getElementById('search').addEventListener('input', e => {{
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {{ searchQuery = e.target.value.trim(); render(); }}, 200);
}});

document.getElementById('sev-filter').addEventListener('change', e => {{ sevFilter = e.target.value; render(); }});
document.getElementById('sort-order').addEventListener('change', e => {{ sortOrder = e.target.value; render(); }});
document.getElementById('limit-select').addEventListener('change', e => {{ limitCount = parseInt(e.target.value); render(); }});

buildStatsBar();
render();
</script>
</body>
</html>
"""


# ─── CLI ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Collect macOS Unified Log events and render an HTML timeline.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )

    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live", action="store_true", help="Collect live from local macOS system")
    mode.add_argument("--archive", metavar="PATH", help="Path to .logarchive directory")
    mode.add_argument("--json", metavar="PATH", nargs="+", help="Pre-collected JSON file(s) from log show --style json")

    parser.add_argument("--hours", type=int, default=DEFAULT_HOURS, help=f"Hours to look back in --live mode (default: {DEFAULT_HOURS})")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help=f"Timeout in seconds per category query (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("--max-events", type=int, default=DEFAULT_MAX_EVENTS, help=f"Cap total events to keep HTML manageable (default: {DEFAULT_MAX_EVENTS}, 0=unlimited)")
    parser.add_argument("--info", action="store_true", help="Include info-level log messages (more events, slower)")
    parser.add_argument("--debug", action="store_true", help="Include info+debug-level log messages (many more events, much slower)")
    parser.add_argument("--output", metavar="PATH", default="timeline.html", help="Output HTML file (default: timeline.html)")

    args = parser.parse_args()

    print("=" * 60)
    print("  macOS Unified Log Timeline Generator")
    print("=" * 60)

    log_levels = []
    if args.debug:
        log_levels = ["--info", "--debug"]
    elif args.info:
        log_levels = ["--info"]

    if args.live:
        if sys.platform != "darwin":
            print("ERROR: --live mode requires macOS.")
            sys.exit(1)
        raw = collect_live(args.hours, timeout=args.timeout, log_levels=log_levels)
        source_desc = f"Live collection — last {args.hours}h — {datetime.now().strftime('%Y-%m-%d %H:%M')}"
    elif args.archive:
        if sys.platform != "darwin":
            print("ERROR: --archive mode requires macOS.")
            sys.exit(1)
        raw = collect_archive(args.archive, timeout=args.timeout, log_levels=log_levels)
        source_desc = f"Archive: {Path(args.archive).name}"
    else:
        raw = load_json_files(args.json)
        source_desc = f"JSON input: {', '.join(Path(p).name for p in args.json)}"

    if not raw:
        print("\n[!] No events collected. Check predicates or input files.")
        sys.exit(0)

    events = normalise(raw)

    if args.max_events > 0 and len(events) > args.max_events:
        print(f"    ⚠ Capping from {len(events):,} to {args.max_events:,} events (use --max-events 0 for unlimited)")
        events = events[:args.max_events]

    if not events:
        print("\n[!] No events after normalisation.")
        sys.exit(0)

    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    html_out = build_html(events, source_desc, generated_at)

    out_path = Path(args.output)
    out_path.write_text(html_out, encoding="utf-8")

    size_kb = out_path.stat().st_size / 1024
    print(f"\n[✓] Written: {out_path} ({size_kb:.1f} KB, {len(events):,} events)")
    print(f"    Open in any browser — fully self-contained, no internet required.")


if __name__ == "__main__":
    main()
