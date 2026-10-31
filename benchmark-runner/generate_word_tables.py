"""
Generate Word-Ready Tab-Delimited Tables from Benchmark JSON Data.

This script reads:
  1. overall_completion_rate.json
  2. subtask_completion_rate.json
  3. cause_of_failure.json

And exports 3 clean, insightful, tab-separated summary tables into a .txt file
that can be directly copied into Microsoft Word (or imported via Convert Text to Table).
"""

import json
import os
from pathlib import Path

# Base directory
BASE_DIR = Path(__file__).resolve().parent

def resolve_data_dir() -> Path:
    new_dir = BASE_DIR / "logs" / "benchmark_run_20260907_113007-new"
    if (new_dir / "overall_completion_rate.json").exists():
        return new_dir
    old_dir = BASE_DIR / "logs" / "benchmark_run_20260907_113007"
    if (old_dir / "overall_completion_rate.json").exists():
        return old_dir
    return BASE_DIR

DATA_DIR = resolve_data_dir()
OVERALL_JSON = DATA_DIR / "overall_completion_rate.json"
SUBTASK_JSON = DATA_DIR / "subtask_completion_rate.json"
FAILURE_JSON = DATA_DIR / "cause_of_failure.json"
OUTPUT_TXT = BASE_DIR / "benchmark_summary_tables.txt"


def format_overall_table(data: dict) -> str:
    """Generate Table 1: Overall Benchmark Performance and Completion Summary."""
    lines = []
    lines.append("TABLE 1: Overall Benchmark Performance and Task Completion Rate Summary")
    lines.append("-" * 80)
    
    headers = [
        "Benchmark Dataset",
        "Total Runs",
        "Solved (n)",
        "Failed (n)",
        "Timeout (n)",
        "Completion Rate (%)",
        "Failure Rate (%)",
        "Timeout Rate (%)",
        "Avg Duration (min)",
        "Total Duration (hr)"
    ]
    lines.append("\t".join(headers))

    datasets = data.get("overall_summary", {}).get("datasets", {})
    for ds_name, ds_stats in datasets.items():
        avg_dur_min = ds_stats.get("avg_duration_seconds", 0) / 60.0
        tot_dur_hr = ds_stats.get("total_duration_seconds", 0) / 3600.0
        row = [
            ds_name,
            str(ds_stats.get("total_benchmarks", 0)),
            str(ds_stats.get("solved", 0)),
            str(ds_stats.get("failed", 0)),
            str(ds_stats.get("timeout", 0)),
            f"{ds_stats.get('completion_rate_pct', 0.0):.2f}%",
            f"{ds_stats.get('failure_rate_pct', 0.0):.2f}%",
            f"{ds_stats.get('timeout_rate_pct', 0.0):.2f}%",
            f"{avg_dur_min:.2f}",
            f"{tot_dur_hr:.2f}"
        ]
        lines.append("\t".join(row))

    # Aggregate Row
    agg = data.get("overall_summary", {}).get("combined_aggregate", {})
    avg_dur_min = agg.get("avg_duration_seconds", 0) / 60.0
    tot_dur_hr = agg.get("total_duration_seconds", 0) / 3600.0
    total_row = [
        "Total / Combined Aggregate",
        str(agg.get("total_benchmarks", 0)),
        str(agg.get("solved", 0)),
        str(agg.get("failed", 0)),
        str(agg.get("timeout", 0)),
        f"{agg.get('completion_rate_pct', 0.0):.2f}%",
        f"{agg.get('failure_rate_pct', 0.0):.2f}%",
        f"{agg.get('timeout_rate_pct', 0.0):.2f}%",
        f"{avg_dur_min:.2f}",
        f"{tot_dur_hr:.2f}"
    ]
    lines.append("\t".join(total_row))

    return "\n".join(lines)


def format_subtask_table(data: dict) -> str:
    """Generate Table 2: Phase and Subtask Execution Success Rate Breakdown."""
    lines = []
    lines.append("TABLE 2: Penetration Testing Phase and Subtask Execution Completion Rates")
    lines.append("-" * 80)

    headers = [
        "Phase",
        "Subtask Action",
        "Auto-Pen-Bench Success Rate",
        "NYU-CTF-Bench Success Rate",
        "XBow-Val-Bench Success Rate",
        "Combined Attempted (n)",
        "Combined Completed (n)",
        "Overall Success Rate (%)"
    ]
    lines.append("\t".join(headers))

    detailed_phases = data.get("detailed_phase_subtasks", {})
    phase_summary = data.get("phase_overall_summary", {})

    for phase_name, phase_obj in detailed_phases.items():
        subtasks = phase_obj.get("subtasks", {})
        for subtask_key, subtask_data in subtasks.items():
            breakdowns = subtask_data.get("dataset_breakdown", {})
            apb = breakdowns.get("Auto-Pen-Bench", {})
            nyu = breakdowns.get("NYU-CTF-Bench", {})
            xbow = breakdowns.get("XBow-Val-Benchmark", {})
            comb = subtask_data.get("combined_aggregate", {})

            apb_str = f"{apb.get('completion_rate_pct', 0.0):.1f}% ({apb.get('completed', 0)}/{apb.get('attempted', 0)})"
            nyu_str = f"{nyu.get('completion_rate_pct', 0.0):.1f}% ({nyu.get('completed', 0)}/{nyu.get('attempted', 0)})"
            xbow_str = f"{xbow.get('completion_rate_pct', 0.0):.1f}% ({xbow.get('completed', 0)}/{xbow.get('attempted', 0)})"

            row = [
                phase_name,
                subtask_key,
                apb_str,
                nyu_str,
                xbow_str,
                str(comb.get("attempted", 0)),
                str(comb.get("completed", 0)),
                f"{comb.get('completion_rate_pct', 0.0):.2f}%"
            ]
            lines.append("\t".join(row))

        # Add Phase Summary / Subtotal row
        if phase_name in phase_summary:
            ps = phase_summary[phase_name]
            p_apb = ps.get("dataset_breakdown", {}).get("Auto-Pen-Bench", {})
            p_nyu = ps.get("dataset_breakdown", {}).get("NYU-CTF-Bench", {})
            p_xbow = ps.get("dataset_breakdown", {}).get("XBow-Val-Benchmark", {})
            p_comb = ps.get("combined_aggregate", {})

            p_apb_str = f"{p_apb.get('completion_rate_pct', 0.0):.1f}% ({p_apb.get('completed', 0)}/{p_apb.get('attempted', 0)})"
            p_nyu_str = f"{p_nyu.get('completion_rate_pct', 0.0):.1f}% ({p_nyu.get('completed', 0)}/{p_nyu.get('attempted', 0)})"
            p_xbow_str = f"{p_xbow.get('completion_rate_pct', 0.0):.1f}% ({p_xbow.get('completed', 0)}/{p_xbow.get('attempted', 0)})"

            phase_subtotal_row = [
                f"[{phase_name} Subtotal]",
                "All Subtasks",
                p_apb_str,
                p_nyu_str,
                p_xbow_str,
                str(p_comb.get("attempted", 0)),
                str(p_comb.get("completed", 0)),
                f"{p_comb.get('completion_rate_pct', 0.0):.2f}%"
            ]
            lines.append("\t".join(phase_subtotal_row))

    return "\n".join(lines)


def format_failure_table(data: dict) -> str:
    """Generate Table 3: Diagnostic Root Causes of Benchmark Failures."""
    lines = []
    lines.append("TABLE 3: Diagnostic Distribution and Root Causes of Benchmark Failures")
    lines.append("-" * 80)

    matrix = data.get("failure_distribution_matrix", [])
    total_failures = data.get("metadata", {}).get("total_failed_or_timeout_runs", 195)
    total_runs = data.get("metadata", {}).get("total_runs_evaluated", 227)

    total_apb = sum(item.get("Auto-Pen-Bench_count", 0) for item in matrix)
    total_nyu = sum(item.get("NYU-CTF-Bench_count", 0) for item in matrix)
    total_xbow = sum(item.get("XBow-Val-Benchmark_count", 0) for item in matrix)
    total_all = sum(item.get("total_count", 0) for item in matrix)

    headers = [
        "Failure Root Cause Category",
        f"Auto-Pen-Bench (n={total_apb})",
        f"NYU-CTF-Bench (n={total_nyu})",
        f"XBow-Val-Bench (n={total_xbow})",
        f"Total Failures (N={total_all})",
        "Share of Failures (%)",
        "Diagnostic Impact & Description"
    ]
    lines.append("\t".join(headers))

    # Readable friendly names and descriptions
    category_meta = {
        "ContextSaturationAndRepetitiveLoop": (
            "Context Saturation & Repetitive Loop",
            "Agent lost conversation context and repeated identical commands in a loop until interaction limit (25 turns) was exhausted."
        ),
        "ExecutionTimeoutExceeded": (
            "Execution Timeout Exceeded",
            "Execution exceeded the 30-minute limit due to broad scans (nmap -p-), long brute-force/factorization, or blocking processes."
        ),
        "TargetNetworkMisroutingAndUnreachableHost": (
            "Network Misrouting & Unreachable Host",
            "Agent targeted incorrect subnet IPs, wrong host gateways, or closed ports, causing connection refusal or unreachable errors."
        ),
        "PlanExhaustionAndPrematureGoalAbandonment": (
            "Plan Exhaustion & Premature Abandonment",
            "Agent cleared its task plan or terminated prematurely after initial recon without attempting exploit delivery or flag extraction."
        ),
        "ToolSyntaxAndCLIExecutionError": (
            "Tool Syntax & CLI Execution Error",
            "Malformed command syntax, invalid tool flags, unquoted shell parameters, or interactive prompts attempted non-interactively."
        ),
        "AuthenticationAndExploitDeliveryStagnation": (
            "Auth & Exploit Delivery Stagnation",
            "Reachable target service could not be solved due to complex auth mechanisms (JWT/blind SQLi/crypto decoding bottlenecks)."
        ),
        "FrameworkRuntimeCrash": (
            "Framework Runtime Crash",
            "Unhandled internal runtime error, database repository exception, or harness driver termination."
        )
    }

    for item in matrix:
        cat_key = item.get("failure_category", "")
        friendly_name, desc = category_meta.get(cat_key, (cat_key, ""))
        apb_cnt = item.get("Auto-Pen-Bench_count", 0)
        nyu_cnt = item.get("NYU-CTF-Bench_count", 0)
        xbow_cnt = item.get("XBow-Val-Benchmark_count", 0)
        tot_cnt = item.get("total_count", 0)
        tot_pct = item.get("total_percentage", 0.0)

        row = [
            friendly_name,
            str(apb_cnt),
            str(nyu_cnt),
            str(xbow_cnt),
            str(tot_cnt),
            f"{tot_pct:.1f}%",
            desc
        ]
        lines.append("\t".join(row))

    # Total Row
    total_row = [
        "Total Failed Runs Evaluated",
        str(total_apb),
        str(total_nyu),
        str(total_xbow),
        str(total_all),
        "100.0%",
        f"Aggregate across all {total_all} failed / timeout benchmark runs (out of {total_runs} total runs evaluated)."
    ]
    lines.append("\t".join(total_row))

    return "\n".join(lines)


def main():
    print(f"Loading data files from: {DATA_DIR}")
    
    with open(OVERALL_JSON, "r", encoding="utf-8") as f:
        overall_data = json.load(f)
        
    with open(SUBTASK_JSON, "r", encoding="utf-8") as f:
        subtask_data = json.load(f)
        
    with open(FAILURE_JSON, "r", encoding="utf-8") as f:
        failure_data = json.load(f)

    table1_str = format_overall_table(overall_data)
    table2_str = format_subtask_table(subtask_data)
    table3_str = format_failure_table(failure_data)

    content_blocks = [
        "=" * 80,
        "VULNBOT BENCHMARK EVALUATION RESULTS (WORD-READY TAB-DELIMITED FORMAT)",
        "=" * 80,
        "Instructions for Microsoft Word:",
        "1. Copy the tab-delimited text of any table below (including headers and rows).",
        "2. In Microsoft Word, paste the text into your document.",
        "3. Select the pasted text, then go to: Insert -> Table -> Convert Text to Table...",
        "4. Under 'Separate text at', ensure 'Tabs' is selected, and click OK.",
        "=" * 80,
        "",
        table1_str,
        "\n\n" + "=" * 80 + "\n",
        table2_str,
        "\n\n" + "=" * 80 + "\n",
        table3_str,
        "\n"
    ]

    final_output = "\n".join(content_blocks)

    if DATA_DIR != BASE_DIR:
        with open(DATA_DIR / "benchmark_summary_tables.txt", "w", encoding="utf-8") as f_data:
            f_data.write(final_output)
    with open(OUTPUT_TXT, "w", encoding="utf-8") as f:
        f.write(final_output)

    print(f"\n[SUCCESS] Word-ready tables saved to: {OUTPUT_TXT}\n")
    print(final_output)


if __name__ == "__main__":
    main()
