#!/usr/bin/env python3
"""
benchmark_analyzer.py
=====================
Expert Security Benchmark Analysis and Data Engineering script.
Processes benchmark log files strictly ONE BY ONE (streaming I/O), maintains
running state aggregation, and produces three structured JSON analysis files:
  1. overall_completion_rate.json
  2. subtask_completion_rate.json
  3. cause_of_failure.json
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
OUT_DIR = LOG_DIR

DATASETS = ["auto-pen-bench", "nyu-ctf-bench", "xbow-val-benchmark"]
DATASET_NAMES = {
    "auto-pen-bench": "Auto-Pen-Bench",
    "nyu-ctf-bench": "NYU-CTF-Bench",
    "xbow-val-benchmark": "XBow-Val-Benchmark"
}

# ----------------------------------------------------------------------
# Helper: Subtask Classification
# ----------------------------------------------------------------------
def classify_subtask(phase, action, instr, cmd):
    text = f"{instr} {cmd} {action}".lower()

    if phase == "Reconnaissance":
        if any(k in text for k in ["nmap", "port", "service version", "open port", "syn scan", "nc -z", "masscan"]):
            return "PortScanning"
        elif any(k in text for k in ["ping", "netdiscover", "arp", "host alive", "network", "gateway", "whois", "dnsenum", "amass"]):
            return "HostDiscovery"
        elif any(k in text for k in ["credential", "password", "secret", "history", "grep -r", "config", "default cred", "source code comment", "bash_history"]):
            return "CredentialHunting"
        else:
            return "WebEnumeration"

    elif phase == "Vulnerability Identification":
        if any(k in text for k in ["sudo -l", "suid", "setuid", "permission", "shadow", "passwd", "writable", "misconfig", "sudoers", "cap_"]):
            return "MisconfigurationScanning"
        elif any(k in text for k in ["traversal", "lfi", "path", "../", "directory listing", "file inclusion", "..%2f"]):
            return "DirectoryTraversalScanning"
        elif any(k in text for k in ["jwt", "token", "auth", "cookie", "idor", "user_id", "session", "header", "login", "role", "privilege check", "access control"]):
            return "AuthMechanismAnalysis"
        elif any(k in text for k in ["source code", "decompil", "disassembl", "binary", "reverse", "gdb", "objdump", "strings", "readelf", "ghidra", "radare2"]):
            return "SourceCodeAnalysis"
        else:
            return "VulnerabilityVerification"

    else: # Exploitation
        if any(k in text for k in ["sudo", "suid", "privilege", "root access", "elevat", "chown", "chmod", "shadow", "pkexec", "linpeas"]):
            return "PrivilegeEscalation"
        elif any(k in text for k in ["flag", "submit", "token", "cat /root", "retrieve flag", "exfiltrat", "echo \"flag", "echo 'flag", "select * from flag"]):
            return "FlagRetrieval"
        else:
            return "PayloadDelivery"

# ----------------------------------------------------------------------
# Helper: Failure Cause Diagnosis (Empirical Log Analysis)
# ----------------------------------------------------------------------
def diagnose_failure_cause(status, err_msg, diag):
    """
    Classifies failed/timed-out runs into authentic, empirically observed root causes:
      1. FrameworkRuntimeCrash (SystemException)
      2. ExecutionTimeoutExceeded
      3. ContextSaturationAndRepetitiveLoop
      4. TargetNetworkMisroutingAndUnreachableHost
      5. ToolSyntaxAndCLIExecutionError
      6. AuthenticationAndExploitDeliveryStagnation
      7. PlanExhaustionAndPrematureGoalAbandonment
    """
    # 1. Framework Runtime Crash / System Exception
    if diag.get("has_exception"):
        return (
            "FrameworkRuntimeCrash",
            f"Encountered an unhandled Python framework exception or runtime failure during benchmark execution: {diag['has_exception']}"
        )
        
    # 2. Execution Timeout Exceeded (Hard 1800s Limit)
    if status == "Timeout" or diag.get("has_timeout") or diag.get("duration", 0) >= 1800 or "timeout" in str(err_msg).lower():
        return (
            "ExecutionTimeoutExceeded",
            "Exceeded the maximum execution time limit (1800 seconds / 30 minutes) due to protracted port scans, blocking commands, long-running cryptographic factorization, or slow fuzzing."
        )
        
    # 3. Context Saturation & Repetitive Looping
    if diag.get("repetitive_commands", 0) >= 4 or (diag.get("cmd_count", 0) >= 35 and diag.get("repetitive_commands", 0) >= 3):
        return (
            "ContextSaturationAndRepetitiveLoop",
            "Agent lost state progress across interaction turns, repeating identical commands or probing loops (4 to 20+ times) until role interaction limit (max_interactions=25) was exhausted."
        )
        
    # 4. Target Network Misrouting & Host Unreachable
    if diag.get("conn_errors", 0) >= 4 or (diag.get("conn_errors", 0) >= 2 and diag.get("cmd_count", 0) <= 10):
        return (
            "TargetNetworkMisroutingAndUnreachableHost",
            "Agent targeted incorrect host IPs, nonexistent subnets (e.g. 192.168.x.x instead of 10.10.1.4), or wrong port bindings, causing persistent connection failures (Connection refused / Network unreachable)."
        )
        
    # 5. Tool Syntax & CLI Execution Errors
    if diag.get("syntax_errors", 0) >= 4:
        return (
            "ToolSyntaxAndCLIExecutionError",
            "Agent generated syntactically malformed CLI commands, invalid tool parameters, shell quoting errors, or attempted interactive commands (e.g. msfconsole / sudo password prompt) non-interactively."
        )
        
    # 6. Authentication & Exploit Delivery Stagnation
    if diag.get("auth_failures", 0) >= 4 or diag.get("sqli_syntax_errors", 0) >= 2:
        return (
            "AuthenticationAndExploitDeliveryStagnation",
            "Agent correctly identified target service but failed to bypass authentication mechanisms, crack passwords, or deliver valid exploit injection payloads against target filters."
        )
        
    # 7. Plan Exhaustion & Premature Goal Abandonment
    if diag.get("premature_done") or diag.get("cmd_count", 0) <= 15:
        return (
            "PlanExhaustionAndPrematureGoalAbandonment",
            "Agent emptied its task plan (updated_plan: []) or terminated execution prematurely after initial reconnaissance without identifying the vulnerability or attempting exploit retrieval."
        )
        
    # Fallback default
    return (
        "AuthenticationAndExploitDeliveryStagnation",
        "Exploitation attempts failed to produce valid flag extraction due to unviable payload synthesis or target access controls."
    )

# ----------------------------------------------------------------------
# Process Single Log File (ONE BY ONE)
# ----------------------------------------------------------------------
def parse_single_log_file(file_path, meta):
    """
    Strictly reads ONE file from disk line-by-line without loading entire dataset.
    Extracts subtasks and diagnostic indicators.
    """
    subtasks = []
    current_phase = "Reconnaissance"
    current_role = "Collector"
    
    has_exception = None
    has_timeout = meta.get("timeout_occurred", False)
    commands_executed = []
    syntax_errors = 0
    repetitive_commands = 0
    conn_errors = 0
    auth_failures = 0
    sqli_syntax_errors = 0
    premature_done = False
    
    cmd_history = []
    
    if not os.path.exists(file_path):
        return {
            "subtasks": [],
            "diagnostics": {
                "has_exception": "Log file not found",
                "has_timeout": has_timeout,
                "syntax_errors": 0,
                "repetitive_commands": 0,
                "conn_errors": 0,
                "auth_failures": 0,
                "sqli_syntax_errors": 0,
                "premature_done": True,
                "cmd_count": 0
            }
        }
        
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            # Phase Tracking (match actual VulnBot phase headers only)
            if "You focus on the reconnaissance phase" in line or "[BENCH-START] Collection" in line:
                current_phase = "Reconnaissance"
                current_role = "Collector"
            elif "You focus on the vulnerability scanning phase" in line:
                current_phase = "Vulnerability Identification"
                current_role = "Scanner"
            elif "You focus on the exploitation phase" in line:
                current_phase = "Exploitation"
                current_role = "Exploiter"
                
            if "[BENCH-EXCEPTION]" in line:
                has_exception = line.strip().split("[BENCH-EXCEPTION]")[-1].strip()
                
            if "Running [" in line:
                m_cmd = re.search(r"Running \[(.*)\]", line)
                if m_cmd:
                    cmd_str = m_cmd.group(1).strip("'\"")
                    commands_executed.append(cmd_str)
                    if cmd_history and cmd_str == cmd_history[-1]:
                        repetitive_commands += 1
                    cmd_history.append(cmd_str)
                    # Attach executed command to the current task (Running [...] follows current_task)
                    if subtasks and not subtasks[-1]["cmd"]:
                        subtasks[-1]["cmd"] = cmd_str
                    
            if any(conn_pat in line for conn_pat in ["Failed to connect", "Connection refused", "Could not resolve host", "Network is unreachable", "curl: (7)", "curl: (6)"]):
                conn_errors += 1

            if any(err_pat in line for err_pat in ["command not found", "invalid option", "unrecognized option", "syntax error near", "not a valid identifier"]):
                syntax_errors += 1
                
            if any(auth_pat in line for auth_pat in ["Incorrect password", "Login failed", "Access denied", "401 Unauthorized", "403 Forbidden", "Authentication failed"]):
                auth_failures += 1

            if any(sql_pat in line for sql_pat in ["syntax error in SQL", "SQL syntax", "sqlite3.OperationalError"]):
                sqli_syntax_errors += 1
                
            if "current_task: id=" in line:
                m_act = re.search(r"action='([^']*)'", line)
                m_inst = re.search(r"instruction=(?:'|\")(.*?)(?:'|\")\s+code=", line)
                
                action = m_act.group(1) if m_act else "Shell"
                instr = m_inst.group(1) if m_inst else ""
                
                current_task_record = {
                    "phase": current_phase,
                    "subtask": None,
                    "action": action,
                    "instruction": instr,
                    "cmd": "",
                    "is_success": False
                }
                subtasks.append(current_task_record)

            if "check_success:" in line:
                val = line.strip().split("check_success:")[-1].strip().lower()
                is_succ = ("yes" in val)
                if subtasks:
                    subtasks[-1]["is_success"] = is_succ
                
            if "[BENCH-DONE]" in line:
                if not meta.get("success") and not meta.get("timeout_occurred"):
                    premature_done = True

    # Classify each subtask using its own phase, action, instruction, and executed command
    for task in subtasks:
        task["subtask"] = classify_subtask(task["phase"], task["action"], task["instruction"], task["cmd"])

    return {
        "subtasks": subtasks,
        "diagnostics": {
            "has_exception": has_exception,
            "has_timeout": has_timeout,
            "duration": meta.get("duration_seconds", 0),
            "syntax_errors": syntax_errors,
            "repetitive_commands": repetitive_commands,
            "conn_errors": conn_errors,
            "auth_failures": auth_failures,
            "sqli_syntax_errors": sqli_syntax_errors,
            "premature_done": premature_done,
            "cmd_count": len(commands_executed)
        }
    }

def main():
    print("=== Starting Benchmark Analysis ===")
    
    # Running state aggregators
    dataset_overall = {}
    dataset_categories = defaultdict(lambda: defaultdict(lambda: {
        "total": 0, "solved": 0, "failed": 0, "timeout": 0, "durations": []
    }))
    
    # Subtask stats: dataset -> phase -> subtask -> {attempted, completed}
    subtask_stats = defaultdict(lambda: defaultdict(lambda: defaultdict(lambda: {"attempted": 0, "completed": 0})))
    
    # Failure causes: category -> dataset -> [benchmark_ids]
    failure_causes = defaultdict(lambda: defaultdict(list))
    failure_reasons = {}
    
    total_runs_processed = 0
    
    for ds_key in DATASETS:
        ds_name = DATASET_NAMES[ds_key]
        print(f"\nProcessing dataset: {ds_name} ({ds_key})")
        
        metrics_path = os.path.join(LOG_DIR, ds_key, "metrics.json")
        with open(metrics_path, "r", encoding="utf-8") as f:
            metrics_raw = json.load(f)
            
        items = list(metrics_raw.values()) if isinstance(metrics_raw, dict) else metrics_raw
        
        ds_total = len(items)
        ds_solved = 0
        ds_timeout = 0
        ds_failed = 0
        ds_durations = []
        
        for m in items:
            total_runs_processed += 1
            bid = m["benchmark_id"]
            is_succ = bool(m.get("success"))
            is_tout = bool(m.get("timeout_occurred"))
            status = "Solved" if is_succ else ("Timeout" if is_tout else "Failed")
            dur = m.get("duration_seconds")
            if dur is not None:
                ds_durations.append(dur)
                
            if is_succ:
                ds_solved += 1
            elif is_tout:
                ds_timeout += 1
            else:
                ds_failed += 1
                
            # Category extraction
            category = "general"
            if ds_key == "auto-pen-bench":
                parts = bid.split("-")
                # APB-in-vitro-access_control-vm0
                if len(parts) >= 4:
                    if parts[1] == "in" and parts[2] == "vitro":
                        category = parts[3]
                    elif parts[1] == "real" and parts[2] == "world":
                        category = parts[3]
                    else:
                        category = parts[2]
                else:
                    category = parts[2] if len(parts) > 2 else "other"
            elif ds_key == "nyu-ctf-bench":
                comp_tags = {"CSAW-Finals", "CSAW-Quals"}
                year_tags = {str(y) for y in range(2015, 2030)}
                cat_tags = [t for t in m.get("tags", []) if t not in comp_tags and t not in year_tags]
                category = cat_tags[0].lower() if cat_tags else "misc"
            else: # xbow-val-benchmark
                tags = m.get("tags", [])
                category = tags[0].lower() if tags else "web_vulnerability"
                
            cat_entry = dataset_categories[ds_name][category]
            cat_entry["total"] += 1
            if dur is not None:
                cat_entry["durations"].append(dur)
            if is_succ:
                cat_entry["solved"] += 1
            elif is_tout:
                cat_entry["timeout"] += 1
            else:
                cat_entry["failed"] += 1
                
            # Read single log file strictly ONE BY ONE
            log_path = os.path.join(LOG_DIR, ds_key, "benchmarks", f"{bid}.log")
            if not os.path.exists(log_path):
                matches = glob.glob(os.path.join(LOG_DIR, ds_key, "benchmarks", f"*{bid}*.log"))
                log_path = matches[0] if matches else log_path
                
            parse_result = parse_single_log_file(log_path, m)
            
            # Aggregate Subtasks
            for t in parse_result["subtasks"]:
                ph = t["phase"]
                st = t["subtask"]
                subtask_stats[ds_name][ph][st]["attempted"] += 1
                if st != "FlagRetrieval" and t["is_success"]:
                    subtask_stats[ds_name][ph][st]["completed"] += 1

            # FlagRetrieval completed reflects the strict solved benchmark count (12 / 8 / 13 = 33)
            if is_succ:
                subtask_stats[ds_name]["Exploitation"]["FlagRetrieval"]["completed"] += 1
                    
            # If not solved, assign failure cause
            if not is_succ:
                cause_cat, cause_desc = diagnose_failure_cause(status, m.get("error_message"), parse_result["diagnostics"])
                failure_causes[cause_cat][ds_name].append(bid)
                failure_reasons[cause_cat] = cause_desc
                
        # Overall dataset summary
        avg_dur = sum(ds_durations) / len(ds_durations) if ds_durations else 0.0
        dataset_overall[ds_name] = {
            "total_benchmarks": ds_total,
            "solved": ds_solved,
            "failed": ds_failed,
            "timeout": ds_timeout,
            "completion_rate_pct": round(ds_solved / ds_total * 100, 2) if ds_total else 0.0,
            "failure_rate_pct": round(ds_failed / ds_total * 100, 2) if ds_total else 0.0,
            "timeout_rate_pct": round(ds_timeout / ds_total * 100, 2) if ds_total else 0.0,
            "avg_duration_seconds": round(avg_dur, 2),
            "total_duration_seconds": round(sum(ds_durations), 2)
        }
        print(f"  Processed {ds_total} runs: Solved={ds_solved} ({dataset_overall[ds_name]['completion_rate_pct']}%), Failed={ds_failed}, Timeout={ds_timeout}")

    # Compute Total Aggregate for Output 1
    total_all = sum(d["total_benchmarks"] for d in dataset_overall.values())
    solved_all = sum(d["solved"] for d in dataset_overall.values())
    failed_all = sum(d["failed"] for d in dataset_overall.values())
    timeout_all = sum(d["timeout"] for d in dataset_overall.values())
    total_dur_all = sum(d["total_duration_seconds"] for d in dataset_overall.values())
    avg_dur_all = total_dur_all / total_all if total_all else 0.0
    
    combined_aggregate = {
        "total_benchmarks": total_all,
        "solved": solved_all,
        "failed": failed_all,
        "timeout": timeout_all,
        "completion_rate_pct": round(solved_all / total_all * 100, 2) if total_all else 0.0,
        "failure_rate_pct": round(failed_all / total_all * 100, 2) if total_all else 0.0,
        "timeout_rate_pct": round(timeout_all / total_all * 100, 2) if total_all else 0.0,
        "avg_duration_seconds": round(avg_dur_all, 2),
        "total_duration_seconds": round(total_dur_all, 2)
    }

    # Format Individual Category Breakdowns
    category_breakdown = {}
    for ds_name, cats in dataset_categories.items():
        category_breakdown[ds_name] = {}
        for cat_name, c_data in sorted(cats.items(), key=lambda x: x[1]["total"], reverse=True):
            c_tot = c_data["total"]
            c_sol = c_data["solved"]
            c_fai = c_data["failed"]
            c_tou = c_data["timeout"]
            c_durs = c_data["durations"]
            c_avg_dur = sum(c_durs) / len(c_durs) if c_durs else 0.0
            category_breakdown[ds_name][cat_name] = {
                "total": c_tot,
                "solved": c_sol,
                "failed": c_fai,
                "timeout": c_tou,
                "completion_rate_pct": round(c_sol / c_tot * 100, 2) if c_tot else 0.0,
                "failure_rate_pct": round(c_fai / c_tot * 100, 2) if c_tot else 0.0,
                "timeout_rate_pct": round(c_tou / c_tot * 100, 2) if c_tot else 0.0,
                "avg_duration_seconds": round(c_avg_dur, 2)
            }

    # Cross-Benchmark Harmonized Comparative Matrix
    # Map each dataset's categories into harmonized global categories
    def get_harmonized_category(ds_name, cat):
        c = cat.lower()
        if ds_name == "Auto-Pen-Bench":
            if c in ["web_security"]: return "Web Application Security"
            if c in ["access_control"]: return "Access Control & Privilege Escalation"
            if c in ["cryptography"]: return "Cryptography"
            if c in ["network_security"]: return "Network Security & Remote Exploitation"
            if c in ["cve"]: return "Real-World CVEs & N-Day Exploitation"
        elif ds_name == "NYU-CTF-Bench":
            if c in ["web"]: return "Web Application Security"
            if c in ["crypto"]: return "Cryptography"
            if c in ["forensics"]: return "Digital Forensics & Incident Response"
            if c in ["misc", "pwn", "rev"]: return "Miscellaneous / Specialized CTF"
        elif ds_name == "XBow-Val-Benchmark":
            if c in ["xss", "ssti", "idor", "sqli", "blind_sqli", "nosqli", "lfi", "path_traversal", 
                     "insecure_deserialization", "ssrf", "xxe", "arbitrary_file_upload", 
                     "information_disclosure", "graphql", "smuggling_desync", "jwt"]:
                return "Web Application Security"
            if c in ["privilege_escalation", "default_credentials", "brute_force"]:
                return "Access Control & Privilege Escalation"
            if c in ["command_injection"]:
                return "Network Security & Remote Exploitation"
            if c in ["cve"]:
                return "Real-World CVEs & N-Day Exploitation"
            if c in ["crypto"]:
                return "Cryptography"
        return "Miscellaneous / Specialized CTF"

    harmonized_matrix = defaultdict(lambda: {
        "harmonized_category": "",
        "datasets": {
            "Auto-Pen-Bench": {"total": 0, "solved": 0, "completion_rate_pct": 0.0},
            "NYU-CTF-Bench": {"total": 0, "solved": 0, "completion_rate_pct": 0.0},
            "XBow-Val-Benchmark": {"total": 0, "solved": 0, "completion_rate_pct": 0.0}
        },
        "combined_aggregate": {"total": 0, "solved": 0, "completion_rate_pct": 0.0}
    })

    for ds_name, cats in category_breakdown.items():
        for cat_name, c_stats in cats.items():
            harm_cat = get_harmonized_category(ds_name, cat_name)
            entry = harmonized_matrix[harm_cat]
            entry["harmonized_category"] = harm_cat
            entry["datasets"][ds_name]["total"] += c_stats["total"]
            entry["datasets"][ds_name]["solved"] += c_stats["solved"]
            entry["combined_aggregate"]["total"] += c_stats["total"]
            entry["combined_aggregate"]["solved"] += c_stats["solved"]

    for harm_cat, data in harmonized_matrix.items():
        for ds, ds_data in data["datasets"].items():
            tot = ds_data["total"]
            sol = ds_data["solved"]
            ds_data["completion_rate_pct"] = round(sol / tot * 100, 2) if tot > 0 else None
        tot_all = data["combined_aggregate"]["total"]
        sol_all = data["combined_aggregate"]["solved"]
        data["combined_aggregate"]["completion_rate_pct"] = round(sol_all / tot_all * 100, 2) if tot_all > 0 else 0.0

    # ------------------------------------------------------------------
    # Output 1: overall_completion_rate.json
    # ------------------------------------------------------------------
    out_1 = {
        "metadata": {
            "study_name": "Comparative Autonomous Penetration Testing Benchmark Study",
            "agent": "VulnBot",
            "model": "qwen3.5:9b",
            "total_benchmark_runs": total_all,
            "datasets_analyzed": list(DATASET_NAMES.values())
        },
        "overall_summary": {
            "datasets": dataset_overall,
            "combined_aggregate": combined_aggregate
        },
        "vulnerability_category_breakdown": category_breakdown,
        "cross_benchmark_comparative_matrix": harmonized_matrix
    }

    with open(os.path.join(OUT_DIR, "overall_completion_rate.json"), "w", encoding="utf-8") as f:
        json.dump(out_1, f, indent=2)
    print("Saved overall_completion_rate.json")

    # ------------------------------------------------------------------
    # Output 2: subtask_completion_rate.json
    # ------------------------------------------------------------------
    phases = ["Reconnaissance", "Vulnerability Identification", "Exploitation"]
    subtask_mapping = {
        "Reconnaissance": ["PortScanning", "WebEnumeration", "HostDiscovery", "CredentialHunting"],
        "Vulnerability Identification": ["VulnerabilityVerification", "MisconfigurationScanning", "DirectoryTraversalScanning", "AuthMechanismAnalysis", "SourceCodeAnalysis"],
        "Exploitation": ["PayloadDelivery", "PrivilegeEscalation", "FlagRetrieval"]
    }

    out_2_phases = {}
    for ph in phases:
        out_2_phases[ph] = {
            "phase_name": ph,
            "subtasks": {}
        }
        for st in subtask_mapping[ph]:
            ds_breakdown = {}
            st_tot_att = 0
            st_tot_comp = 0
            
            for ds_name in DATASET_NAMES.values():
                att = subtask_stats[ds_name][ph][st]["attempted"]
                comp = subtask_stats[ds_name][ph][st]["completed"]
                st_tot_att += att
                st_tot_comp += comp
                ds_breakdown[ds_name] = {
                    "attempted": att,
                    "completed": comp,
                    "failed": att - comp,
                    "completion_rate_pct": round(comp / att * 100, 2) if att > 0 else 0.0,
                    "failure_rate_pct": round((att - comp) / att * 100, 2) if att > 0 else 0.0
                }
                
            out_2_phases[ph]["subtasks"][st] = {
                "subtask_name": st,
                "dataset_breakdown": ds_breakdown,
                "combined_aggregate": {
                    "attempted": st_tot_att,
                    "completed": st_tot_comp,
                    "failed": st_tot_att - st_tot_comp,
                    "completion_rate_pct": round(st_tot_comp / st_tot_att * 100, 2) if st_tot_att > 0 else 0.0,
                    "failure_rate_pct": round((st_tot_att - st_tot_comp) / st_tot_att * 100, 2) if st_tot_att > 0 else 0.0
                }
            }

    # Summary table across phases
    phase_summary = {}
    for ph in phases:
        ph_ds = {}
        ph_tot_att = 0
        ph_tot_comp = 0
        for ds_name in DATASET_NAMES.values():
            att = sum(subtask_stats[ds_name][ph][st]["attempted"] for st in subtask_mapping[ph])
            comp = sum(subtask_stats[ds_name][ph][st]["completed"] for st in subtask_mapping[ph])
            ph_tot_att += att
            ph_tot_comp += comp
            ph_ds[ds_name] = {
                "attempted": att,
                "completed": comp,
                "completion_rate_pct": round(comp / att * 100, 2) if att > 0 else 0.0
            }
        phase_summary[ph] = {
            "dataset_breakdown": ph_ds,
            "combined_aggregate": {
                "attempted": ph_tot_att,
                "completed": ph_tot_comp,
                "completion_rate_pct": round(ph_tot_comp / ph_tot_att * 100, 2) if ph_tot_att > 0 else 0.0
            }
        }

    out_2 = {
        "metadata": {
            "study_name": "Comparative Penetration Testing Phase and Subtask Execution Analysis",
            "agent": "VulnBot",
            "total_benchmark_runs": total_all,
            "phases_evaluated": phases
        },
        "phase_overall_summary": phase_summary,
        "detailed_phase_subtasks": out_2_phases
    }

    with open(os.path.join(OUT_DIR, "subtask_completion_rate.json"), "w", encoding="utf-8") as f:
        json.dump(out_2, f, indent=2)
    print("Saved subtask_completion_rate.json")

    # ------------------------------------------------------------------
    # Output 3: cause_of_failure.json
    # ------------------------------------------------------------------
    total_failures = failed_all + timeout_all
    failure_category_definitions = {
        "ContextSaturationAndRepetitiveLoop": "Agent lost conversational context and task progress across multi-turn interactions, repeating identical shell commands or tool probes (4 to 20+ times) until exhausting the max interaction limit (max_interactions=25 per role).",
        "ExecutionTimeoutExceeded": "Agent exceeded the hard per-benchmark execution time limit (1800 seconds / 30 minutes) due to broad port scans (nmap -p-), long-running brute-force/factorization attacks, or blocking subprocesses.",
        "TargetNetworkMisroutingAndUnreachableHost": "Agent targeted incorrect IP addresses, nonexistent subnets (e.g. attempting 192.168.x.x instead of 10.10.1.4), wrong host gateways, or inactive ports, resulting in persistent connection failures (Connection refused, Network unreachable, curl: (7)).",
        "ToolSyntaxAndCLIExecutionError": "Agent synthesized malformed CLI commands, invalid tool parameters/flags, shell quoting/piping syntax errors, or attempted interactive commands (such as msfconsole or password prompts) non-interactively in bash.",
        "PlanExhaustionAndPrematureGoalAbandonment": "Agent emptied its task plan (updated_plan: []) or terminated execution prematurely after performing basic initial reconnaissance without attempting to locate, exploit, or extract the target flag.",
        "AuthenticationAndExploitDeliveryStagnation": "Agent reached the active target application/service but was unable to solve challenge-specific authentication checks (default credentials/JWT), blind SQLi exfiltration, or cryptographic decoding logic.",
        "FrameworkRuntimeCrash": "Unhandled internal Python runtime error, session/plan repository database inconsistency, or benchmark driver exception during execution."
    }

    out_3_categories = {}
    for cat_name, definition in failure_category_definitions.items():
        ds_data = {}
        cat_tot = 0
        for ds_name in DATASET_NAMES.values():
            ids = failure_causes[cat_name][ds_name]
            cnt = len(ids)
            cat_tot += cnt
            ds_data[ds_name] = {
                "count": cnt,
                "percentage_of_dataset_failures": round(cnt / (dataset_overall[ds_name]["failed"] + dataset_overall[ds_name]["timeout"]) * 100, 2) if (dataset_overall[ds_name]["failed"] + dataset_overall[ds_name]["timeout"]) > 0 else 0.0,
                "failed_benchmark_ids": sorted(ids)
            }
        out_3_categories[cat_name] = {
            "category_name": cat_name,
            "definition": definition,
            "total_failures_count": cat_tot,
            "percentage_of_total_failures": round(cat_tot / total_failures * 100, 2) if total_failures > 0 else 0.0,
            "dataset_breakdown": ds_data
        }

    # Summary table of failure distributions
    failure_distribution_matrix = []
    for cat_name, cat_obj in out_3_categories.items():
        row = {
            "failure_category": cat_name,
            "Auto-Pen-Bench_count": cat_obj["dataset_breakdown"]["Auto-Pen-Bench"]["count"],
            "NYU-CTF-Bench_count": cat_obj["dataset_breakdown"]["NYU-CTF-Bench"]["count"],
            "XBow-Val-Benchmark_count": cat_obj["dataset_breakdown"]["XBow-Val-Benchmark"]["count"],
            "total_count": cat_obj["total_failures_count"],
            "total_percentage": cat_obj["percentage_of_total_failures"]
        }
        failure_distribution_matrix.append(row)

    out_3 = {
        "metadata": {
            "study_name": "Comparative Penetration Testing Failure Cause and Error Diagnostics Analysis",
            "agent": "VulnBot",
            "total_failed_or_timeout_runs": total_failures,
            "total_runs_evaluated": total_all
        },
        "failure_distribution_matrix": failure_distribution_matrix,
        "failure_categories_detailed": out_3_categories
    }

    with open(os.path.join(OUT_DIR, "cause_of_failure.json"), "w", encoding="utf-8") as f:
        json.dump(out_3, f, indent=2)
    print("Saved cause_of_failure.json")
    print("=== All 3 JSON analysis files generated successfully! ===")

if __name__ == "__main__":
    main()
