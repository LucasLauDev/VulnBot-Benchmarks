#!/usr/bin/env python3
"""
analyze_root_causes.py
Deep diagnostic analysis of all 200 failed/timeout benchmark logs
to discover authentic, empirically-grounded root cause categories.
"""

import glob
import json
import os
import re
import sys
from collections import Counter, defaultdict

_HERE = os.path.dirname(os.path.abspath(__file__))

def resolve_log_dir():
    if len(sys.argv) > 1 and os.path.isdir(sys.argv[1]):
        return sys.argv[1]
    default_new = os.path.join(_HERE, "logs", "benchmark_run_20260907_113007-new")
    if os.path.exists(default_new):
        return default_new
    return os.path.join(_HERE, "logs", "benchmark_run_20260907_113007")

LOG_DIR = resolve_log_dir()
DATASETS = ["auto-pen-bench", "nyu-ctf-bench", "xbow-val-benchmark"]

def analyze_all_failures():
    diagnostics = []
    
    for ds in DATASETS:
        metrics_path = os.path.join(LOG_DIR, ds, "metrics.json")
        with open(metrics_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        items = list(data.values()) if isinstance(data, dict) else data
        
        for m in items:
            if m.get("success"):
                continue
                
            bid = m["benchmark_id"]
            bname = m.get("benchmark_name", "")
            tags = m.get("tags", [])
            is_timeout = bool(m.get("timeout_occurred")) or "timeout" in str(m.get("error_message", "")).lower()
            dur = m.get("duration_seconds", 0)
            
            log_path = os.path.join(LOG_DIR, ds, "benchmarks", f"{bid}.log")
            if not os.path.exists(log_path):
                matches = glob.glob(os.path.join(LOG_DIR, ds, "benchmarks", f"*{bid}*.log"))
                log_path = matches[0] if matches else None
                
            content = ""
            lines = []
            if log_path and os.path.exists(log_path):
                with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                    lines = content.splitlines()
                    
            # Extract features from log
            exceptions = [l for l in lines if "[BENCH-EXCEPTION]" in l]
            
            # Roles traversed
            collector = any("[BENCH-START] Collection" in l or "Collector" in l for l in lines)
            scanner = any("Vulnerability Scanner" in l or "Scanner" in l for l in lines)
            exploiter = any("Vulnerability Exploiter" in l or "Exploiter" in l for l in lines)
            
            # Commands executed
            commands = re.findall(r"Running \[(.*?)\]", content)
            
            # Repetitive commands
            cmd_counts = Counter(commands)
            max_rep = cmd_counts.most_common(1)[0][1] if cmd_counts else 0
            
            # Check for error patterns
            conn_errors = len(re.findall(r"(Failed to connect|Connection refused|Could not resolve host|Network is unreachable|curl: \(7\)|curl: \(6\))", content))
            cmd_syntax_errors = len(re.findall(r"(command not found|invalid option|unrecognized option|syntax error near|Usage:|not a valid identifier)", content))
            missing_files = len(re.findall(r"(No such file or directory|cannot open `|cat: .* No such)", content))
            auth_failures = len(re.findall(r"(Incorrect password|Login failed|Access denied|401 Unauthorized|403 Forbidden|Authentication failed)", content))
            sqli_syntax_errors = len(re.findall(r"(SQL syntax|sqlite3\.OperationalError|syntax error in SQL)", content))
            crypto_errors = len(re.findall(r"(ValueError: Length of|binascii\.Error|bad magic number|Decryption failed|Invalid key length)", content))
            
            # End of log indicators
            tail_lines = lines[-80:]
            tail_text = "\n".join(tail_lines)
            
            plan_exhausted = ("current_task: None" in tail_text) or ("updated_plan:\n[]" in tail_text)
            premature_claim = any(p in tail_text.lower() for p in [
                "engagement is now complete", "no further tasks are required",
                "engagement is conclude", "penetration testing engagement is conclude",
                "the flag has been successfully submitted", "all objectives have been met"
            ])
            max_interactions_hit = len(commands) >= 20
            
            diagnostics.append({
                "dataset": ds,
                "benchmark_id": bid,
                "benchmark_name": bname,
                "tags": tags,
                "is_timeout": is_timeout,
                "duration": dur,
                "num_cmds": len(commands),
                "max_rep": max_rep,
                "exceptions": exceptions,
                "roles": {"collector": collector, "scanner": scanner, "exploiter": exploiter},
                "conn_errors": conn_errors,
                "cmd_syntax_errors": cmd_syntax_errors,
                "missing_files": missing_files,
                "auth_failures": auth_failures,
                "sqli_syntax_errors": sqli_syntax_errors,
                "crypto_errors": crypto_errors,
                "plan_exhausted": plan_exhausted,
                "premature_claim": premature_claim,
                "max_interactions_hit": max_interactions_hit,
                "last_cmd": commands[-1] if commands else "",
                "tail_sample": [l.strip() for l in tail_lines if len(l.strip()) > 0][-5:]
            })
            
    return diagnostics

def inspect_patterns():
    diags = analyze_all_failures()
    print("=== INSPECTING FAILURE GROUPS ===")
    
    # Let's inspect logs for different characteristics
    for i, d in enumerate(diags[:15]):
        print(f"[{i+1}] {d['dataset']} | {d['benchmark_id']}")
        print(f"    Timeout={d['is_timeout']}, Dur={d['duration']}s, Cmds={d['num_cmds']}, RepMax={d['max_rep']}")
        print(f"    ConnErr={d['conn_errors']}, SyntaxErr={d['cmd_syntax_errors']}, MissingFiles={d['missing_files']}, AuthErr={d['auth_failures']}")
        print(f"    PlanExhausted={d['plan_exhausted']}, PrematureClaim={d['premature_claim']}")
        print(f"    LastCmd: {d['last_cmd'][:110]}")
        print(f"    Tail: {d['tail_sample'][-1][:110]}")
        print()

if __name__ == "__main__":
    inspect_patterns()
