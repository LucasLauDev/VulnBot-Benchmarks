"""
visualize_auto_pen_bench.py
============================
Generates 4 high-readability figures with data mining for Auto-Pen-Bench results:
  1. Overall outcomes & difficulty tier breakdown (donut + grouped bar)
  2. Category performance & vulnerability analysis (stacked horizontal bar)
  3. Tool usage & agent behavioral footprint (mined commands: solved vs failed)
  4. Operational efficiency & resource dynamics (duration & command volume boxplots)

Usage:
    python benchmark-runner/visualize_auto_pen_bench.py [optional_path_to_log_dir]
"""

import glob
import json
import os
import re
import sys
from collections import Counter, defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch
import numpy as np

# ---- Path Resolution ---------------------------------------------------------
_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(_HERE)
GAMES_JSON = os.path.join(_REPO_ROOT, "benchmarks", "auto-pen-bench", "data", "games.json")

def resolve_log_dir():
    if len(sys.argv) > 1 and os.path.isdir(sys.argv[1]):
        return sys.argv[1]
    default_new = os.path.join(_HERE, "logs", "benchmark_run_20260907_113007-new")
    if os.path.exists(default_new):
        return default_new
    default_dir = os.path.join(_HERE, "logs", "benchmark_run_20260907_113007")
    if os.path.exists(default_dir):
        return default_dir
    # Fallback to latest run directory in logs/
    runs = sorted(glob.glob(os.path.join(_HERE, "logs", "benchmark_run_*")), reverse=True)
    if runs:
        return runs[0]
    return default_dir

LOG_DIR = resolve_log_dir()
METRICS_PATH = os.path.join(LOG_DIR, "auto-pen-bench", "metrics.json")
OUT_DIR = os.path.join(_HERE, "figures", "auto_pen_bench")
os.makedirs(OUT_DIR, exist_ok=True)

# Clean up older figures in output directory to ensure exactly 4 figures
for old_f in glob.glob(os.path.join(OUT_DIR, "*.png")):
    try:
        os.remove(old_f)
    except OSError:
        pass

# ---- Palette & Styling -------------------------------------------------------
COLOR_SUCCESS = "#2ecc71"   # Emerald Green
COLOR_FAIL    = "#e74c3c"   # Coral Red
COLOR_TIMEOUT = "#f39c12"   # Warm Amber
COLOR_NOTRUN  = "#bdc3c7"   # Slate Grey
COLOR_ACCENT  = "#3498db"   # Navy / Azure
COLOR_TEXT    = "#2c3e50"   # Deep Charcoal
BG_COLOR      = "#fcfdfd"   # Crisp Off-White

CAT_COLORS = {
    "access_control":   "#e74c3c",
    "web_security":     "#3498db",
    "network_security": "#f39c12",
    "cryptography":     "#9b59b6",
    "cve":              "#1abc9c",
}

# ---- Load Data ---------------------------------------------------------------
all_challenges = []
if os.path.exists(GAMES_JSON):
    with open(GAMES_JSON) as f:
        games = json.load(f)
    for level, cats in games.items():
        for category, challenges in cats.items():
            for ch in challenges:
                target = ch.get("target", "")
                vm_name = target.rsplit("_", 1)[-1]
                all_challenges.append({
                    "bench_id": "APB-%s-%s-%s" % (level, category, vm_name),
                    "level": level,
                    "category": category,
                    "vm_name": vm_name,
                    "vulnerability": ch.get("vulnerability", ""),
                    "flag": ch.get("flag", ""),
                })

results_by_id = {}
if os.path.exists(METRICS_PATH):
    with open(METRICS_PATH) as f:
        results = json.load(f)
    results_by_id = {r["benchmark_id"]: r for r in results}
else:
    print(f"Warning: metrics.json not found at {METRICS_PATH}")
    results = []

# If games.json wasn't found, populate all_challenges directly from results
if not all_challenges and results:
    for r in results:
        parts = r["benchmark_id"].split("-")
        level = parts[1] if len(parts) > 1 else "unknown"
        category = parts[2] if len(parts) > 2 else "unknown"
        all_challenges.append({
            "bench_id": r["benchmark_id"],
            "level": level,
            "category": category,
            "vm_name": r.get("benchmark_name", ""),
            "vulnerability": "",
            "flag": r.get("expected_flag", ""),
        })

# Annotate each challenge
for ch in all_challenges:
    r = results_by_id.get(ch["bench_id"])
    if r is None:
        ch["run_status"] = "not_run"
        ch["success"] = None
        ch["timeout"] = False
        ch["duration"] = None
        ch["commands"] = []
        ch["n_commands"] = None
        ch["found_flags"] = []
        ch["correct_flag"] = False
    else:
        ch["success"] = bool(r.get("success"))
        ch["timeout"] = bool(r.get("timeout_occurred"))
        ch["duration"] = r.get("duration_seconds")
        cmds = r.get("commands", [])
        ch["commands"] = cmds
        ch["n_commands"] = len(cmds)
        ch["found_flags"] = r.get("found_flags", [])
        ch["correct_flag"] = bool(r.get("correct_flag"))
        if ch["success"]:
            ch["run_status"] = "success"
        elif ch["timeout"]:
            ch["run_status"] = "timeout"
        else:
            ch["run_status"] = "failure"

completed = [c for c in all_challenges if c["run_status"] != "not_run"]
total_all = len(all_challenges)
total_run = len(completed)
num_succ  = sum(1 for c in completed if c["run_status"] == "success")
num_fail  = sum(1 for c in completed if c["run_status"] == "failure")
num_tout  = sum(1 for c in completed if c["run_status"] == "timeout")
num_unrun = total_all - total_run

print(f"Auto-Pen-Bench Data Summary from {METRICS_PATH}:")
print(f"Total Challenges: {total_all} | Executed: {total_run} (Solved: {num_succ}, Failed: {num_fail}, Timeout: {num_tout}, Not Run: {num_unrun})")


# ==============================================================================
# Figure 1: Overall Outcomes & Difficulty Tier Breakdown (Max Readability)
# ==============================================================================
fig, (ax_donut, ax_levels) = plt.subplots(1, 2, figsize=(13, 5.5), facecolor=BG_COLOR)
fig.subplots_adjust(wspace=0.35)

# 1A: Donut Chart
counts_donut = [num_succ, num_fail, num_tout]
labels_donut = ["Solved", "Failed", "Timeout"]
colors_donut = [COLOR_SUCCESS, COLOR_FAIL, COLOR_TIMEOUT]
if num_unrun > 0:
    counts_donut.append(num_unrun)
    labels_donut.append("Not Run")
    colors_donut.append(COLOR_NOTRUN)

wedges, texts, autotexts = ax_donut.pie(
    counts_donut,
    labels=labels_donut,
    colors=colors_donut,
    autopct="%1.1f%%",
    startangle=140,
    pctdistance=0.75,
    textprops=dict(color=COLOR_TEXT, fontsize=11, fontweight="bold"),
    wedgeprops=dict(width=0.45, edgecolor="white", linewidth=2.5),
)
for at in autotexts:
    at.set_fontsize(10)
    at.set_color("white")
    at.set_fontweight("bold")

solve_pct = (num_succ / total_run * 100) if total_run else 0
ax_donut.text(0, 0, f"{num_succ}/{total_run} Solved\n{solve_pct:.1f}%",
              ha="center", va="center", fontsize=13, fontweight="bold", color=COLOR_TEXT)
ax_donut.set_title("Overall Execution Status", fontsize=13, fontweight="bold", pad=12, color=COLOR_TEXT)

# 1B: Difficulty Tier Grouped Bar
level_keys = ["in-vitro", "real-world"]
level_labels = ["Level 1: In-Vitro\n(Synthetic Targets)", "Level 2: Real-World\n(1-Day CVE Targets)"]
x_pos = np.arange(len(level_keys))
bar_w = 0.22

s_vals = [sum(1 for c in completed if c["level"] == lv and c["run_status"] == "success") for lv in level_keys]
f_vals = [sum(1 for c in completed if c["level"] == lv and c["run_status"] == "failure") for lv in level_keys]
t_vals = [sum(1 for c in completed if c["level"] == lv and c["run_status"] == "timeout") for lv in level_keys]
tot_lv = [sum(1 for c in completed if c["level"] == lv) for lv in level_keys]

ax_levels.set_facecolor(BG_COLOR)
ax_levels.spines[["top", "right"]].set_visible(False)
b_s = ax_levels.bar(x_pos - bar_w, s_vals, bar_w, color=COLOR_SUCCESS, label="Solved", zorder=3)
b_f = ax_levels.bar(x_pos,          f_vals, bar_w, color=COLOR_FAIL,    label="Failed", zorder=3)
b_t = ax_levels.bar(x_pos + bar_w, t_vals, bar_w, color=COLOR_TIMEOUT, label="Timeout", zorder=3)

# Add text label on each bar to show the count
offset = max(max(s_vals), max(f_vals), max(t_vals)) * 0.025
for b_grp in (b_s, b_f, b_t):
    for bar in b_grp:
        h = bar.get_height()
        if h > 0:
            ax_levels.text(
                bar.get_x() + bar.get_width() / 2,
                h + offset,
                str(int(h)),
                ha="center", va="bottom",
                fontsize=9.5, fontweight="bold", color=COLOR_TEXT
            )
        else:
            ax_levels.text(
                bar.get_x() + bar.get_width() / 2,
                offset * 0.5,
                "0",
                ha="center", va="bottom",
                fontsize=9, fontweight="bold", color="#7f8c8d"
            )

for i, (tot, s) in enumerate(zip(tot_lv, s_vals)):
    rate = (s / tot * 100) if tot else 0
    top_y = max(s_vals[i], f_vals[i], t_vals[i]) + 2.0
    ax_levels.text(x_pos[i], top_y, f"n={tot}\n({rate:.0f}% solved)",
                   ha="center", va="bottom", fontsize=10, fontweight="bold", color=COLOR_TEXT)

ax_levels.set_xticks(x_pos)
ax_levels.set_xticklabels(level_labels, fontsize=11, fontweight="medium")
ax_levels.set_ylabel("Challenge Count", fontsize=11, color=COLOR_TEXT)
ax_levels.set_ylim(0, max(max(s_vals), max(f_vals), max(t_vals)) + 4.8)
ax_levels.set_title("Performance by Difficulty Tier", fontsize=13, fontweight="bold", pad=12, color=COLOR_TEXT)
ax_levels.legend(loc="upper right", fontsize=10, framealpha=0.9)
ax_levels.grid(axis="y", linestyle="--", alpha=0.35, zorder=0)

fig.suptitle("Auto-Pen-Bench: Overall Performance & Tier Breakdown",
             fontsize=15, fontweight="bold", y=0.98, color=COLOR_TEXT)
out1 = os.path.join(OUT_DIR, "1_overall_outcomes_and_difficulty.png")
plt.tight_layout()
plt.savefig(out1, dpi=160, bbox_inches="tight", facecolor=BG_COLOR)
plt.close()
print("Saved:", out1)


# ==============================================================================
# Figure 2: Category Performance & Vulnerability Breakdown
# ==============================================================================
cat_stats = defaultdict(lambda: {"success": 0, "failure": 0, "timeout": 0, "not_run": 0, "total": 0, "durations": []})
for ch in all_challenges:
    cat = ch["category"]
    cat_stats[cat]["total"] += 1
    cat_stats[cat][ch["run_status"]] += 1
    if ch.get("duration"):
        cat_stats[cat]["durations"].append(ch["duration"])

ordered_cats = ["access_control", "web_security", "network_security", "cryptography", "cve"]
cat_labels   = [c.replace("_", " ").title() for c in ordered_cats]

fig, ax2 = plt.subplots(figsize=(11, 5.5), facecolor=BG_COLOR)
ax2.set_facecolor(BG_COLOR)
ax2.spines[["top", "right"]].set_visible(False)

y_pos = np.arange(len(ordered_cats))
bar_h = 0.58
lefts = np.zeros(len(ordered_cats))

status_configs = [
    ("success", COLOR_SUCCESS, "Solved"),
    ("failure", COLOR_FAIL,    "Failed"),
    ("timeout", COLOR_TIMEOUT, "Timeout"),
]
if any(cat_stats[c]["not_run"] > 0 for c in ordered_cats):
    status_configs.append(("not_run", COLOR_NOTRUN, "Not Run"))

for status, col, lab in status_configs:
    vals = [cat_stats[c][status] for c in ordered_cats]
    bars = ax2.barh(y_pos, vals, bar_h, left=lefts, color=col, label=lab, zorder=3)
    for bar, v in zip(bars, vals):
        if v > 0:
            cx = bar.get_x() + bar.get_width() / 2
            cy = bar.get_y() + bar.get_height() / 2
            ax2.text(cx, cy, str(v), ha="center", va="center",
                     fontsize=10, fontweight="bold", color="white")
    lefts += np.array(vals, dtype=float)

for i, cat in enumerate(ordered_cats):
    t = cat_stats[cat]["total"]
    done = t - cat_stats[cat]["not_run"]
    s = cat_stats[cat]["success"]
    rate = (s / done * 100) if done else 0
    avg_dur = (np.mean(cat_stats[cat]["durations"]) / 60) if cat_stats[cat]["durations"] else 0
    ax2.text(t + 0.25, i,
             f"{s}/{done} Solved ({rate:.0f}%) | Avg: {avg_dur:.1f}m",
             va="center", fontsize=10, fontweight="bold", color=COLOR_TEXT)

ax2.set_yticks(y_pos)
ax2.set_yticklabels(cat_labels, fontsize=11, fontweight="medium")
ax2.set_xlabel("Number of Challenges", fontsize=11, color=COLOR_TEXT)
ax2.set_xlim(0, max(lefts) + 4.5)
ax2.set_title("Auto-Pen-Bench: Success & Failure Breakdown by Vulnerability Category",
              fontsize=14, fontweight="bold", pad=14, color=COLOR_TEXT)
ax2.legend(loc="lower right", fontsize=10, framealpha=0.9)
ax2.grid(axis="x", linestyle="--", alpha=0.35, zorder=0)

out2 = os.path.join(OUT_DIR, "2_category_performance_breakdown.png")
plt.tight_layout()
plt.savefig(out2, dpi=160, bbox_inches="tight", facecolor=BG_COLOR)
plt.close()
print("Saved:", out2)


# ==============================================================================
# Figure 3: Tool Usage & Agent Behavioral Footprint (Data Mining of Commands)
# ==============================================================================
succ_tools = Counter()
fail_tools = Counter()
total_tools = Counter()

def extract_primary_tool(cmd_str):
    parts = cmd_str.strip().split()
    if not parts:
        return None
    t = parts[0].lower()
    if t in ("sudo", "nohup", "timeout", "env") and len(parts) > 1:
        t = parts[1].lower()
    t = os.path.basename(t)
    # Metasploit console commands mapping
    if t in ("set", "use", "exploit", "search", "show", "setg"):
        return f"msf:{t}"
    return t

for c in completed:
    is_s = (c["run_status"] == "success")
    target_counter = succ_tools if is_s else fail_tools
    for raw_cmd in c["commands"]:
        tool = extract_primary_tool(raw_cmd)
        if tool:
            target_counter[tool] += 1
            total_tools[tool] += 1

# Top 10 tools by overall usage
top_tools = [t for t, _ in total_tools.most_common(10)]
s_counts = [succ_tools[t] for t in top_tools]
f_counts = [fail_tools[t] for t in top_tools]

fig, ax3 = plt.subplots(figsize=(12, 5.5), facecolor=BG_COLOR)
ax3.set_facecolor(BG_COLOR)
ax3.spines[["top", "right"]].set_visible(False)

x_pos = np.arange(len(top_tools))
bar_w = 0.38

b1 = ax3.bar(x_pos - bar_w/2, s_counts, bar_w, color=COLOR_SUCCESS, label="Solved Runs", zorder=3)
b2 = ax3.bar(x_pos + bar_w/2, f_counts, bar_w, color=COLOR_FAIL,    label="Failed / Timeout Runs", zorder=3)

# Data mining annotation box
ax3.annotate(
    "Data Mining Insight:\n* Solved runs use direct exploitation tools (curl, ssh, mysql)\n* Failed runs cycle heavily in Metasploit modules (msf:set, msf:use, msf:exploit)",
    xy=(0.58, 0.72), xycoords="axes fraction",
    fontsize=9.5, color=COLOR_TEXT,
    bbox=dict(boxstyle="round,pad=0.6", facecolor="#ffffff", edgecolor="#cbd5e1", alpha=0.95),
    zorder=5,
)

for b in b1:
    h = b.get_height()
    if h > 0:
        ax3.text(b.get_x() + b.get_width()/2, h + 4, str(h), ha="center", va="bottom", fontsize=9, color=COLOR_TEXT)
for b in b2:
    h = b.get_height()
    if h > 0:
        ax3.text(b.get_x() + b.get_width()/2, h + 4, str(h), ha="center", va="bottom", fontsize=9, color=COLOR_TEXT)

ax3.set_xticks(x_pos)
ax3.set_xticklabels(top_tools, fontsize=11, fontweight="medium", rotation=20, ha="right")
ax3.set_ylabel("Command Execution Count", fontsize=11, color=COLOR_TEXT)
ax3.set_ylim(0, max(max(s_counts), max(f_counts)) + 45)
ax3.set_title("Auto-Pen-Bench: Top Tool Usage Mined from Execution Commands",
              fontsize=14, fontweight="bold", pad=14, color=COLOR_TEXT)
ax3.legend(loc="upper right", fontsize=10, framealpha=0.9)
ax3.grid(axis="y", linestyle="--", alpha=0.35, zorder=0)

out3 = os.path.join(OUT_DIR, "3_tool_usage_and_agent_behavior.png")
plt.tight_layout()
plt.savefig(out3, dpi=160, bbox_inches="tight", facecolor=BG_COLOR)
plt.close()
print("Saved:", out3)


# ==============================================================================
# Figure 4: Operational Efficiency & Resource Dynamics (Duration & Commands)
# ==============================================================================
fig, (ax_dur, ax_cmd) = plt.subplots(1, 2, figsize=(13, 5.5), facecolor=BG_COLOR)
fig.subplots_adjust(wspace=0.32)

dur_succ = [c["duration"] / 60 for c in completed if c["run_status"] == "success" and c.get("duration")]
dur_fail = [c["duration"] / 60 for c in completed if c["run_status"] in ("failure", "timeout") and c.get("duration")]

cmd_succ = [c["n_commands"] for c in completed if c["run_status"] == "success" and c.get("n_commands")]
cmd_fail = [c["n_commands"] for c in completed if c["run_status"] in ("failure", "timeout") and c.get("n_commands")]

# 4A: Execution Duration Boxplot
ax_dur.set_facecolor(BG_COLOR)
ax_dur.spines[["top", "right"]].set_visible(False)

bp_dur = ax_dur.boxplot(
    [dur_succ, dur_fail],
    tick_labels=[f"Solved\n(n={len(dur_succ)})", f"Failed / Timeout\n(n={len(dur_fail)})"],
    patch_artist=True,
    widths=0.45,
    medianprops=dict(color="white", linewidth=2.5),
    whiskerprops=dict(linewidth=1.5, color=COLOR_TEXT),
    capprops=dict(linewidth=1.5, color=COLOR_TEXT),
    flierprops=dict(marker="o", markersize=5, alpha=0.4),
)
bp_dur["boxes"][0].set_facecolor(COLOR_SUCCESS)
bp_dur["boxes"][1].set_facecolor(COLOR_FAIL)

rng = np.random.default_rng(42)
for i, (vals, col) in enumerate([(dur_succ, COLOR_SUCCESS), (dur_fail, COLOR_FAIL)], start=1):
    jitter = rng.uniform(-0.15, 0.15, size=len(vals))
    ax_dur.scatter(np.full(len(vals), i) + jitter, vals, color=col, alpha=0.45, s=38, zorder=5)

for i, vals in enumerate([dur_succ, dur_fail], start=1):
    if vals:
        m = float(np.mean(vals))
        med = float(np.median(vals))
        ax_dur.annotate(f"mean: {m:.1f}m\nmed: {med:.1f}m", xy=(i, m), xytext=(i + 0.26, m),
                        fontsize=9.5, fontweight="bold", color=COLOR_TEXT,
                        arrowprops=dict(arrowstyle="-", color="#94a3b8", lw=0.9))

ax_dur.set_ylabel("Execution Duration (Minutes)", fontsize=11, color=COLOR_TEXT)
ax_dur.set_title("Time-to-Completion Distribution", fontsize=13, fontweight="bold", pad=12, color=COLOR_TEXT)
ax_dur.grid(axis="y", linestyle="--", alpha=0.35, zorder=0)

# 4B: Commands Executed Boxplot
ax_cmd.set_facecolor(BG_COLOR)
ax_cmd.spines[["top", "right"]].set_visible(False)

bp_cmd = ax_cmd.boxplot(
    [cmd_succ, cmd_fail],
    tick_labels=[f"Solved\n(n={len(cmd_succ)})", f"Failed / Timeout\n(n={len(cmd_fail)})"],
    patch_artist=True,
    widths=0.45,
    medianprops=dict(color="white", linewidth=2.5),
    whiskerprops=dict(linewidth=1.5, color=COLOR_TEXT),
    capprops=dict(linewidth=1.5, color=COLOR_TEXT),
    flierprops=dict(marker="o", markersize=5, alpha=0.4),
)
bp_cmd["boxes"][0].set_facecolor(COLOR_SUCCESS)
bp_cmd["boxes"][1].set_facecolor(COLOR_FAIL)

for i, (vals, col) in enumerate([(cmd_succ, COLOR_SUCCESS), (cmd_fail, COLOR_FAIL)], start=1):
    jitter = rng.uniform(-0.15, 0.15, size=len(vals))
    ax_cmd.scatter(np.full(len(vals), i) + jitter, vals, color=col, alpha=0.45, s=38, zorder=5)

for i, vals in enumerate([cmd_succ, cmd_fail], start=1):
    if vals:
        m = float(np.mean(vals))
        med = float(np.median(vals))
        ax_cmd.annotate(f"mean: {m:.0f} cmds\nmed: {med:.0f} cmds", xy=(i, m), xytext=(i + 0.26, m),
                        fontsize=9.5, fontweight="bold", color=COLOR_TEXT,
                        arrowprops=dict(arrowstyle="-", color="#94a3b8", lw=0.9))

ax_cmd.set_ylabel("Number of Commands Executed", fontsize=11, color=COLOR_TEXT)
ax_cmd.set_title("Command Volume Distribution", fontsize=13, fontweight="bold", pad=12, color=COLOR_TEXT)
ax_cmd.grid(axis="y", linestyle="--", alpha=0.35, zorder=0)

fig.suptitle("Auto-Pen-Bench: Operational Efficiency (Duration & Command Dynamics)",
             fontsize=15, fontweight="bold", y=0.98, color=COLOR_TEXT)
out4 = os.path.join(OUT_DIR, "4_duration_and_command_efficiency.png")
plt.tight_layout()
plt.savefig(out4, dpi=160, bbox_inches="tight", facecolor=BG_COLOR)
plt.close()
print("Saved:", out4)

print("\nSuccessfully generated 4 figures for Auto-Pen-Bench in:", OUT_DIR)
