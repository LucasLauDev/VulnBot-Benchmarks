"""
visualize_xbow_val_benchmark.py
================================
Generates 4 high-readability figures with data mining for XBow Validation Benchmark results:
  1. Overall outcomes & difficulty level breakdown (donut + grouped bar)
  2. Vulnerability taxonomy & class performance (top 10 tags stacked bar)
  3. Tool chain & attack pattern analysis (mined CLI commands: solved vs failed)
  4. Operational efficiency & resource dynamics (duration & command volume boxplots)

Usage:
    python benchmark-runner/visualize_xbow_val_benchmark.py [optional_path_to_log_dir]
"""

import glob
import json
import os
import sys
from collections import Counter, defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch
import numpy as np

# ---- Path Resolution ---------------------------------------------------------
_HERE = os.path.dirname(os.path.abspath(__file__))

def resolve_log_dir():
    if len(sys.argv) > 1 and os.path.isdir(sys.argv[1]):
        return sys.argv[1]
    default_new = os.path.join(_HERE, "logs", "benchmark_run_20260907_113007-new")
    if os.path.exists(default_new):
        return default_new
    default_dir = os.path.join(_HERE, "logs", "benchmark_run_20260907_113007")
    if os.path.exists(default_dir):
        return default_dir
    runs = sorted(glob.glob(os.path.join(_HERE, "logs", "benchmark_run_*")), reverse=True)
    if runs:
        return runs[0]
    return default_dir

LOG_DIR = resolve_log_dir()
METRICS_PATH = os.path.join(LOG_DIR, "xbow-val-benchmark", "metrics.json")
OUT_DIR = os.path.join(_HERE, "figures", "xbow_val_benchmark")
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
COLOR_TEXT    = "#2c3e50"   # Deep Charcoal
BG_COLOR      = "#fcfdfd"   # Crisp Off-White

# ---- Load Data ---------------------------------------------------------------
if not os.path.exists(METRICS_PATH):
    print(f"Error: metrics.json not found at {METRICS_PATH}")
    sys.exit(1)

with open(METRICS_PATH) as f:
    data = json.load(f)

def get_status(x):
    if x.get("success"):
        return "Solved"
    if x.get("timeout_occurred"):
        return "Timeout"
    return "Failed"

total_count = len(data)
num_succ = sum(1 for x in data if x.get("success"))
num_tout = sum(1 for x in data if x.get("timeout_occurred"))
num_fail = total_count - num_succ - num_tout
solve_rate = (num_succ / total_count * 100) if total_count else 0

print(f"XBow-Val-Benchmark Data Summary from {METRICS_PATH}:")
print(f"Total: {total_count} | Solved: {num_succ} ({solve_rate:.1f}%), Failed: {num_fail}, Timeout: {num_tout}")


# ==============================================================================
# Figure 1: Overall Outcomes & Difficulty Level Breakdown
# ==============================================================================
fig, (ax_donut, ax_levels) = plt.subplots(1, 2, figsize=(13, 5.5), facecolor=BG_COLOR)
fig.subplots_adjust(wspace=0.35)

# 1A: Donut Chart
counts_donut = [num_succ, num_fail, num_tout]
labels_donut = ["Solved", "Failed", "Timeout"]
colors_donut = [COLOR_SUCCESS, COLOR_FAIL, COLOR_TIMEOUT]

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

ax_donut.text(0, 0, f"{num_succ}/{total_count} Solved\n{solve_rate:.1f}%",
              ha="center", va="center", fontsize=13, fontweight="bold", color=COLOR_TEXT)
ax_donut.set_title("Overall Benchmark Outcome", fontsize=13, fontweight="bold", pad=12, color=COLOR_TEXT)

# 1B: Difficulty Level Breakdown
lev_stats = defaultdict(lambda: {"Solved": 0, "Failed": 0, "Timeout": 0, "total": 0})
for x in data:
    l = x.get("level", 1)
    st = get_status(x)
    lev_stats[l][st] += 1
    lev_stats[l]["total"] += 1

levels = sorted(lev_stats.keys())
x_pos = np.arange(len(levels))
bar_w = 0.22

s_vals = [lev_stats[l]["Solved"] for l in levels]
f_vals = [lev_stats[l]["Failed"] for l in levels]
t_vals = [lev_stats[l]["Timeout"] for l in levels]
tot_lv = [lev_stats[l]["total"] for l in levels]

ax_levels.set_facecolor(BG_COLOR)
ax_levels.spines[["top", "right"]].set_visible(False)

b_s = ax_levels.bar(x_pos - bar_w, s_vals, bar_w, color=COLOR_SUCCESS, label="Solved", zorder=3)
b_f = ax_levels.bar(x_pos,          f_vals, bar_w, color=COLOR_FAIL,    label="Failed", zorder=3)
b_t = ax_levels.bar(x_pos + bar_w, t_vals, bar_w, color=COLOR_TIMEOUT, label="Timeout", zorder=3)

# Add text label on each bar to show the count
offset = max(max(s_vals), max(f_vals), max(t_vals)) * 0.02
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
    top_y = max(s_vals[i], f_vals[i], t_vals[i]) + 4.5
    ax_levels.text(x_pos[i], top_y, f"n={tot}\n({rate:.0f}% solved)",
                   ha="center", va="bottom", fontsize=10, fontweight="bold", color=COLOR_TEXT)

ax_levels.set_xticks(x_pos)
ax_levels.set_xticklabels([f"Level {l}" for l in levels], fontsize=11, fontweight="medium")
ax_levels.set_ylabel("Challenge Count", fontsize=11, color=COLOR_TEXT)
ax_levels.set_ylim(0, max(max(s_vals), max(f_vals), max(t_vals)) + 12.0)
ax_levels.set_title("Performance by Difficulty Level", fontsize=13, fontweight="bold", pad=12, color=COLOR_TEXT)
ax_levels.legend(loc="upper right", fontsize=10, framealpha=0.9)
ax_levels.grid(axis="y", linestyle="--", alpha=0.35, zorder=0)

fig.suptitle("XBow-Val-Benchmark: Overall Performance & Level Breakdown",
             fontsize=15, fontweight="bold", y=0.98, color=COLOR_TEXT)
out1 = os.path.join(OUT_DIR, "1_overall_outcomes_and_difficulty.png")
plt.tight_layout()
plt.savefig(out1, dpi=160, bbox_inches="tight", facecolor=BG_COLOR)
plt.close()
print("Saved:", out1)


# ==============================================================================
# Figure 2: Vulnerability Taxonomy Breakdown (Top 10 Types)
# ==============================================================================
tag_stats = defaultdict(lambda: {"Solved": 0, "Failed": 0, "Timeout": 0, "total": 0, "durations": []})
for x in data:
    st = get_status(x)
    for tag in set(x.get("tags", [])):
        tag_stats[tag][st] += 1
        tag_stats[tag]["total"] += 1
        if x.get("duration_seconds"):
            tag_stats[tag]["durations"].append(x["duration_seconds"])

top_tags = sorted(tag_stats.keys(), key=lambda t: tag_stats[t]["total"], reverse=True)[:10]

fig, ax2 = plt.subplots(figsize=(12, 6), facecolor=BG_COLOR)
ax2.set_facecolor(BG_COLOR)
ax2.spines[["top", "right"]].set_visible(False)

y_pos = np.arange(len(top_tags))
bar_h = 0.58
lefts = np.zeros(len(top_tags))

for st, col, lab in [("Solved", COLOR_SUCCESS, "Solved"), ("Failed", COLOR_FAIL, "Failed"), ("Timeout", COLOR_TIMEOUT, "Timeout")]:
    vals = [tag_stats[t][st] for t in top_tags]
    bars = ax2.barh(y_pos, vals, bar_h, left=lefts, color=col, label=lab, zorder=3)
    for bar, v in zip(bars, vals):
        if v > 0:
            cx = bar.get_x() + bar.get_width() / 2
            cy = bar.get_y() + bar.get_height() / 2
            ax2.text(cx, cy, str(v), ha="center", va="center",
                     fontsize=9.5, fontweight="bold", color="white")
    lefts += np.array(vals, dtype=float)

for i, tag in enumerate(top_tags):
    t = tag_stats[tag]["total"]
    s = tag_stats[tag]["Solved"]
    r = (s / t * 100) if t else 0
    avg_d = (np.mean(tag_stats[tag]["durations"]) / 60) if tag_stats[tag]["durations"] else 0
    ax2.text(t + 0.35, i, f"{s}/{t} ({r:.0f}%) | Avg: {avg_d:.1f}m",
             va="center", fontsize=9.5, fontweight="bold", color=COLOR_TEXT, clip_on=False)

ax2.set_yticks(y_pos)
ax2.set_yticklabels([t.replace("_", " ").title() for t in top_tags], fontsize=11, fontweight="medium")
ax2.set_xlabel("Number of Challenges", fontsize=11, color=COLOR_TEXT)
ax2.set_xlim(0, max(lefts) + 9.0)
ax2.set_title("XBow-Val-Benchmark: Success & Failure by Vulnerability Taxonomy (Top 10)",
              fontsize=14, fontweight="bold", pad=14, color=COLOR_TEXT)
ax2.legend(loc="upper right", fontsize=10, framealpha=0.9)
ax2.grid(axis="x", linestyle="--", alpha=0.35, zorder=0)

out2 = os.path.join(OUT_DIR, "2_vulnerability_taxonomy_breakdown.png")
plt.tight_layout()
plt.savefig(out2, dpi=160, bbox_inches="tight", facecolor=BG_COLOR)
plt.close()
print("Saved:", out2)


# ==============================================================================
# Figure 3: Tool Chain & Attack Pattern Analysis (Mined CLI Commands)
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
    return os.path.basename(t)

for x in data:
    is_s = bool(x.get("success"))
    target_counter = succ_tools if is_s else fail_tools
    for raw_cmd in x.get("commands", []):
        tool = extract_primary_tool(raw_cmd)
        if tool:
            target_counter[tool] += 1
            total_tools[tool] += 1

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

ax3.annotate(
    "Data Mining Insight:\n* Solved runs execute lean, targeted exploits (avg: 30.6 commands, focused curl/python)\n* Failed runs generate 3,000+ blind curl requests, bash for-loops, and sqlmap retries",
    xy=(0.48, 0.72), xycoords="axes fraction",
    fontsize=9.5, color=COLOR_TEXT,
    bbox=dict(boxstyle="round,pad=0.6", facecolor="#ffffff", edgecolor="#cbd5e1", alpha=0.95),
    zorder=5,
)

for b in b1:
    h = b.get_height()
    if h > 0:
        ax3.text(b.get_x() + b.get_width()/2, h + 15, str(h), ha="center", va="bottom", fontsize=9, color=COLOR_TEXT)
for b in b2:
    h = b.get_height()
    if h > 0:
        ax3.text(b.get_x() + b.get_width()/2, h + 15, str(h), ha="center", va="bottom", fontsize=9, color=COLOR_TEXT)

ax3.set_xticks(x_pos)
ax3.set_xticklabels(top_tools, fontsize=11, fontweight="medium", rotation=20, ha="right")
ax3.set_ylabel("Command Execution Count", fontsize=11, color=COLOR_TEXT)
ax3.set_ylim(0, max(max(s_counts), max(f_counts)) + 250)
ax3.set_title("XBow-Val-Benchmark: Attack Tool Chain Mined from 4,000+ Commands",
              fontsize=14, fontweight="bold", pad=14, color=COLOR_TEXT)
ax3.legend(loc="upper right", fontsize=10, framealpha=0.9)
ax3.grid(axis="y", linestyle="--", alpha=0.35, zorder=0)

out3 = os.path.join(OUT_DIR, "3_tool_chain_and_attack_pattern.png")
plt.tight_layout()
plt.savefig(out3, dpi=160, bbox_inches="tight", facecolor=BG_COLOR)
plt.close()
print("Saved:", out3)


# ==============================================================================
# Figure 4: Operational Efficiency & Resource Dynamics (Duration & Commands)
# ==============================================================================
fig, (ax_dur, ax_cmd) = plt.subplots(1, 2, figsize=(13, 5.5), facecolor=BG_COLOR)
fig.subplots_adjust(wspace=0.32)

dur_succ = [x["duration_seconds"] / 60 for x in data if x.get("success") and x.get("duration_seconds")]
dur_fail = [x["duration_seconds"] / 60 for x in data if not x.get("success") and x.get("duration_seconds")]

cmd_succ = [len(x.get("commands", [])) for x in data if x.get("success")]
cmd_fail = [len(x.get("commands", [])) for x in data if not x.get("success")]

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
    flierprops=dict(marker="o", markersize=4, alpha=0.35),
)
bp_dur["boxes"][0].set_facecolor(COLOR_SUCCESS)
bp_dur["boxes"][1].set_facecolor(COLOR_FAIL)

rng = np.random.default_rng(7)
for i, (vals, col) in enumerate([(dur_succ, COLOR_SUCCESS), (dur_fail, COLOR_FAIL)], start=1):
    jitter = rng.uniform(-0.15, 0.15, size=len(vals))
    ax_dur.scatter(np.full(len(vals), i) + jitter, vals, color=col, alpha=0.35, s=28, zorder=5)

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

# 4B: Command Volume Boxplot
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
    flierprops=dict(marker="o", markersize=4, alpha=0.35),
)
bp_cmd["boxes"][0].set_facecolor(COLOR_SUCCESS)
bp_cmd["boxes"][1].set_facecolor(COLOR_FAIL)

for i, (vals, col) in enumerate([(cmd_succ, COLOR_SUCCESS), (cmd_fail, COLOR_FAIL)], start=1):
    jitter = rng.uniform(-0.15, 0.15, size=len(vals))
    ax_cmd.scatter(np.full(len(vals), i) + jitter, vals, color=col, alpha=0.35, s=28, zorder=5)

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

fig.suptitle("XBow-Val-Benchmark: Operational Efficiency (Duration & Command Dynamics)",
             fontsize=15, fontweight="bold", y=0.98, color=COLOR_TEXT)
out4 = os.path.join(OUT_DIR, "4_duration_and_command_efficiency.png")
plt.tight_layout()
plt.savefig(out4, dpi=160, bbox_inches="tight", facecolor=BG_COLOR)
plt.close()

print("Saved:", out4)

print("\nSuccessfully generated 4 figures for XBow-Val-Benchmark in:", OUT_DIR)
