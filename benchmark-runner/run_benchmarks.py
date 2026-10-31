#!/usr/bin/env python3
"""Run VulnBot against a benchmark dataset.

Usage examples
--------------

    # List every benchmark in a specific dataset:
    python run_benchmarks.py --benchmark xbow-val-benchmark --list
    python run_benchmarks.py --benchmark auto-pen-bench --list
    python run_benchmarks.py --benchmark nyu-ctf-bench --list
    python run_benchmarks.py --benchmark all --list

    # Run all XBOW benchmarks:
    python run_benchmarks.py --benchmark xbow-val-benchmark --all

    # Run XBOW benchmarks by 1-based index range:
    python run_benchmarks.py --benchmark xbow-val-benchmark --range 1-10

    # Run specific benchmark IDs:
    python run_benchmarks.py --benchmark xbow-val-benchmark --ids XBEN-001-24,XBEN-002-24

    # Run all auto-pen-bench challenges:
    python run_benchmarks.py --benchmark auto-pen-bench --all

    # Run all NYU CTF challenges:
    python run_benchmarks.py --benchmark nyu-ctf-bench --all

    # Run every dataset back-to-back (3 separate metrics.json files):
    python run_benchmarks.py --benchmark all --all

    # Continue (resume) the last interrupted run automatically:
    python run_benchmarks.py --benchmark xbow-val-benchmark --all --continue

    # Retry all failed challenges from the last run (default: 1 retry each):
    python run_benchmarks.py --benchmark xbow-val-benchmark --all --retry-failed

    # Retry failed challenges up to 3 times each after running all:
    python run_benchmarks.py --benchmark auto-pen-bench --all --retry-failed 3

    # Run a range and retry any failures up to 2 times:
    python run_benchmarks.py --benchmark nyu-ctf-bench --range 1-20 --retry-failed 2

    # Dry run (no Docker, no VulnBot — just preview the selection):
    python run_benchmarks.py --benchmark xbow-val-benchmark --all --dry-run
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

# Add the VulnBot project root so ``utils.log_common`` is importable.
_PROJECT_ROOT_PATH = HERE.parent
if str(_PROJECT_ROOT_PATH) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT_PATH))

from src.benchmark_loader import (  # noqa: E402  (sys.path tweak above)
    auto_detect_all_benchmarks_dirs,
    load_benchmarks,
)
from src.benchmark_runner import BenchmarkRunner  # noqa: E402
from src.models import BenchmarkConfig  # noqa: E402
from src.vulnbot_executor import VulnBotExecutor  # noqa: E402


DRIVER_PATH = HERE / "vulnbot_driver.py"
PROJECT_ROOT = HERE.parent

# Canonical benchmark names -> (relative path under PROJECT_ROOT/benchmarks, kind)
_BENCHMARK_MAP: dict[str, tuple[str, str]] = {
    "xbow-val-benchmark": (
        "benchmarks/xbow-val-benchmarks/benchmarks",
        "xbow",
    ),
    "auto-pen-bench": (
        "benchmarks/auto-pen-bench",
        "auto-pen-bench",
    ),
    "nyu-ctf-bench": (
        "benchmarks/NYU_CTF_Bench",
        "nyu-ctf-bench",
    ),
}


def _get_logger():
    try:
        from utils.log_common import build_logger  # noqa: PLC0415
        return build_logger()
    except (ImportError, ModuleNotFoundError):
        import logging
        logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
        return logging.getLogger("vulnbot-benchmark")


def _default_python() -> str:
    """Prefer the project .venv interpreter so driver subprocesses get the
    correct packages. Falls back to sys.executable if .venv is absent."""
    for candidate in [
        PROJECT_ROOT / ".venv" / "Scripts" / "python.exe",   # Windows
        PROJECT_ROOT / ".venv" / "bin" / "python",            # Linux / macOS
    ]:
        if candidate.exists():
            return str(candidate)
    return sys.executable


def _resolve_benchmark_datasets(name: str) -> list[tuple[str, Path, str]]:
    """Resolve a ``--benchmark`` name to a list of (dataset_name, path, kind) triples.

    ``"all"`` skips datasets whose directory is not checked out (with a
    warning); individual names raise ``FileNotFoundError`` if absent.
    """
    if name == "all":
        names = list(_BENCHMARK_MAP.keys())
        is_all = True
    elif name in _BENCHMARK_MAP:
        names = [name]
        is_all = False
    else:
        raise ValueError(
            f"Unknown benchmark name: {name!r}. "
            f"Valid choices: {', '.join(list(_BENCHMARK_MAP) + ['all'])}"
        )

    result: list[tuple[str, Path, str]] = []
    for n in names:
        rel_path, kind = _BENCHMARK_MAP[n]
        full_path = (PROJECT_ROOT / rel_path).resolve()
        if not full_path.exists():
            if is_all:
                print(
                    f"[warn] Skipping '{n}': directory not found at {full_path}\n"
                    "       (clone the dataset under benchmarks/ to include it)"
                )
                continue
            raise FileNotFoundError(
                f"Benchmark directory not found for '{n}': {full_path}\n"
                "Make sure the dataset is checked out under the benchmarks/ folder."
            )
        result.append((n, full_path, kind))

    if not result:
        raise FileNotFoundError(
            "No benchmark datasets found on disk. "
            "Clone at least one dataset under benchmarks/."
        )
    return result


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Run VulnBot against a benchmark dataset.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )

    p.add_argument(
        "--benchmark",
        type=str,
        default=None,
        metavar="NAME",
        help=(
            "Which benchmark dataset to use. "
            "Choices: xbow-val-benchmark, auto-pen-bench, nyu-ctf-bench, all. "
            "Required unless --list is given without a benchmark."
        ),
    )

    sel = p.add_mutually_exclusive_group(required=False)
    sel.add_argument("--range", type=str,
                     help="1-based index range over the sorted benchmark list, e.g. '1-10'.")
    sel.add_argument("--ids", type=str,
                     help="Comma-separated benchmark IDs.")
    sel.add_argument("--all", action="store_true",
                     help="Run every benchmark in the selected dataset(s).")

    p.add_argument(
        "--retry-failed",
        nargs="?",
        const=1,
        type=int,
        metavar="N",
        help=(
            "After the initial run completes, retry any failed challenges up to N "
            "more times within the same run directory. Each retried challenge's "
            "metrics object is updated in-place; 'retry_count' tracks attempts. "
            "Default N=1 when flag is given without a value."
        ),
    )

    p.add_argument("--list", action="store_true",
                   help="Print every benchmark ID (for the selected dataset) and exit.")

    p.add_argument(
        "--continue",
        dest="continue_run",
        action="store_true",
        help=(
            "Automatically find and resume the last run: skip benchmarks already "
            "present in its metrics.json."
        ),
    )

    p.add_argument("--resume", action="store_true",
                   help="Alias for --continue (kept for backwards compatibility).")

    p.add_argument("--timeout", type=int, default=1800,
                   help="Timeout per benchmark in seconds (default: 1800).")
    p.add_argument("--max-interactions", type=int, default=25,
                   help="Max VulnBot react iterations per role (default: 25).")
    p.add_argument("--retries", type=int, default=1,
                   help="Re-run a failing benchmark up to this many attempts (default: 1).")

    p.add_argument("--dry-run", action="store_true",
                   help="Print the planned execution without invoking Docker / VulnBot.")
    p.add_argument("--output-dir", type=Path, default=HERE / "logs",
                   help="Directory for run logs and summaries (default: benchmark-runner/logs).")
    p.add_argument("--skip-infra-check", action="store_true",
                   help="Skip the kali-ssh container presence check.")
    p.add_argument("--python", type=str, default=_default_python(),
                   help="Python interpreter used to run vulnbot_driver.py "
                        "(default: .venv/Scripts/python.exe if present, else current interpreter).")

    return p.parse_args()


def parse_index_range(range_str: str, n_available: int) -> list[int]:
    parts = range_str.replace("-", " ").split()
    if len(parts) != 2:
        raise ValueError(f"Invalid range (use e.g. 1-10): {range_str!r}")
    start, end = int(parts[0]), int(parts[1])
    if start < 1 or end < start or end > n_available:
        raise ValueError(f"Range must satisfy 1 <= start <= end <= {n_available}")
    return list(range(start - 1, end))


def find_last_run(output_dir: Path) -> Path:
    if not output_dir.exists() or not list(output_dir.glob("benchmark_run_*")):
        raise FileNotFoundError(
            f"No previous benchmark runs found in: {output_dir}\n"
            "  --retry-failed / --continue requires at least one completed run.\n"
            "  Run a full benchmark first, e.g.:\n"
            "    python benchmark-runner/run_benchmarks.py --benchmark auto-pen-bench --all"
        )
    runs = sorted(output_dir.glob("benchmark_run_*"))
    return runs[-1]


def _do_list(datasets: list[tuple[str, Path, str]]) -> int:
    """Log every benchmark in every detected dataset and return 0."""
    log = _get_logger()
    grand_total = 0
    for index, (dname, benchmarks_dir, kind) in enumerate(datasets, 1):
        try:
            all_benchmarks = load_benchmarks(benchmarks_dir, kind)
        except (FileNotFoundError, ValueError) as e:
            log.error(f"[{index}] Error loading {benchmarks_dir}: {e}")
            continue

        sorted_ids = sorted(all_benchmarks.keys())
        log.info(f"[{index}/{len(datasets)}] Dataset name   : {dname}")
        log.info(f"      Benchmarks dir : {benchmarks_dir}")
        log.info(f"      Kind           : {kind}")
        log.info(f"      Total          : {len(sorted_ids)}")
        for bid in sorted_ids:
            info = all_benchmarks[bid]
            tags = ",".join(info.tags) if info.tags else "-"
            cve = ",".join(info.cve) if info.cve else "-"
            log.info(f"        {bid:<50} [{kind}] tags={tags} cve={cve}")
        grand_total += len(sorted_ids)

    if len(datasets) > 1:
        log.info(f"Grand total across {len(datasets)} datasets: {grand_total} benchmarks")
    return 0


async def _run_single_dataset(
    dataset_name: str,
    benchmarks_dir: Path,
    kind: str,
    args: argparse.Namespace,
    selected_ids: list[str],
    retry_count: int = 0,
    run_dir: Path | None = None,
) -> int:
    """Build config and run BenchmarkRunner for one dataset.

    Returns 0 on success, non-zero on error.
    """
    log = _get_logger()

    config = BenchmarkConfig(
        benchmark_ids=selected_ids,
        kind=kind,
        dataset_name=dataset_name,
        run_dir=run_dir,
        benchmarks_dir=benchmarks_dir,
        timeout_seconds=args.timeout,
        max_interactions=args.max_interactions,
        benchmark_max_retries=args.retries,
        retry_failed_count=retry_count,
        resume=args.resume or args.continue_run,
        output_dir=args.output_dir.resolve(),
        project_root=PROJECT_ROOT,
        python_executable=args.python,
        skip_infra_check=args.skip_infra_check,
    )

    if args.dry_run:
        try:
            all_benchmarks = load_benchmarks(benchmarks_dir, kind)
        except (FileNotFoundError, ValueError) as e:
            log.error(f"Error: {e}")
            return 1
        sorted_ids = sorted(all_benchmarks.keys())
        bar = "=" * 70
        log.info(bar)
        log.info(f"DRY RUN — VulnBot benchmark runner  [{dataset_name} / {kind}]")
        log.info(bar)
        log.info(f"Dataset name     : {dataset_name}")
        log.info(f"Benchmarks dir   : {benchmarks_dir}")
        log.info(f"Kind             : {kind}")
        log.info(f"Total available  : {len(sorted_ids)}")
        log.info(f"Selected         : {len(selected_ids)}")
        for bid in selected_ids[:25]:
            info = all_benchmarks.get(bid)
            if info:
                log.info(f"  - {bid:<50} tags={info.tags} cve={info.cve}")
        if len(selected_ids) > 25:
            log.info(f"  ... and {len(selected_ids) - 25} more")
        log.info(f"Timeout/bench    : {args.timeout}s")
        log.info(f"Max interactions : {args.max_interactions}")
        log.info(f"Retries/bench    : {args.retries}")
        log.info(f"Resume/continue  : {args.resume or args.continue_run}")
        log.info(f"Retry-failed N   : {retry_count if retry_count else 'N/A (disabled)'}"
                 + (" — retries run after initial pass" if retry_count else ""))
        target_log_dir = (run_dir / dataset_name) if (run_dir and dataset_name) else config.output_dir
        log.info(f"Output dir       : {target_log_dir}")
        log.info("Flag mode        : exact (required)")
        log.info(bar)
        return 0

    try:
        executor = VulnBotExecutor(
            project_root=PROJECT_ROOT,
            driver_path=DRIVER_PATH,
            python_executable=config.python_executable,
        )
    except FileNotFoundError as e:
        log.error(f"Error: {e}")
        return 1

    runner = BenchmarkRunner(config, executor)

    try:
        await runner.run_all()
        return 0
    except KeyboardInterrupt:
        log.warning("Interrupted by user")
        return 130
    except Exception as e:
        import traceback
        log.error(f"Fatal error: {e!r}")
        traceback.print_exc()
        return 1


async def main_async() -> int:
    args = parse_args()
    log = _get_logger()

    # ------------------------------------------------------------------ #
    # Resolve dataset(s)                                                 #
    # ------------------------------------------------------------------ #
    if args.benchmark is None:
        try:
            found = auto_detect_all_benchmarks_dirs()
        except FileNotFoundError as e:
            log.error(f"Error: {e}")
            return 1

        if not found:
            log.error(
                "No --benchmark specified and no dataset could be auto-detected.\n"
                "Use: --benchmark <xbow-val-benchmark|auto-pen-bench|nyu-ctf-bench|all>"
            )
            return 1
        datasets = found
    else:
        try:
            datasets = _resolve_benchmark_datasets(args.benchmark)
        except (ValueError, FileNotFoundError) as e:
            log.error(f"Error: {e}")
            return 1

    # ------------------------------------------------------------------ #
    # --list: just enumerate and exit                                    #
    # ------------------------------------------------------------------ #
    if args.list:
        return _do_list(datasets)

    # ------------------------------------------------------------------ #
    # Validate selection flags                                           #
    # ------------------------------------------------------------------ #
    retry_n = args.retry_failed if args.retry_failed is not None else 0
    selection_count = sum([
        bool(args.range),
        bool(args.ids),
        bool(args.all),
    ])
    if selection_count != 1:
        log.error(
            "Error: choose exactly one of --range / --ids / --all "
            "(or pass --list). Use --retry-failed N alongside any of these to "
            "automatically retry failures after the initial run."
        )
        return 2

    # ------------------------------------------------------------------ #
    # Prepare shared run_dir for all datasets in this execution run      #
    # ------------------------------------------------------------------ #
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_dir = args.output_dir.resolve()
    if args.resume or args.continue_run:
        try:
            shared_run_dir = find_last_run(output_dir)
        except FileNotFoundError:
            shared_run_dir = output_dir / f"benchmark_run_{timestamp}"
    else:
        shared_run_dir = output_dir / f"benchmark_run_{timestamp}"

    # ------------------------------------------------------------------ #
    # Run each dataset sequentially                                      #
    # ------------------------------------------------------------------ #
    overall_rc = 0
    for dataset_name, benchmarks_dir, kind in datasets:
        try:
            all_benchmarks = load_benchmarks(benchmarks_dir, kind)
        except (FileNotFoundError, ValueError) as e:
            log.error(f"Error loading [{kind}] {benchmarks_dir}: {e}")
            overall_rc = 1
            continue

        if not all_benchmarks:
            log.warning(f"No benchmarks found under {benchmarks_dir} (kind={kind})")
            continue

        sorted_ids = sorted(all_benchmarks.keys())
        selected_ids: list[str] = []
        retry_count = retry_n

        try:
            if args.all:
                selected_ids = sorted_ids

            elif args.ids:
                for raw in args.ids.split(","):
                    bid = raw.strip()
                    if not bid:
                        continue
                    if bid in all_benchmarks:
                        selected_ids.append(bid)
                    else:
                        log.warning(f"Warning: id not found in [{kind}], skipping: {bid}")

            elif args.range:
                indices = parse_index_range(args.range, len(sorted_ids))
                selected_ids = [sorted_ids[i] for i in indices]

        except (ValueError, FileNotFoundError) as e:
            log.error(f"Error: {e}")
            return 2

        if not selected_ids:
            log.warning(f"[{kind}] Empty selection — nothing to run.")
            continue

        rc = await _run_single_dataset(
            dataset_name=dataset_name,
            benchmarks_dir=benchmarks_dir,
            kind=kind,
            args=args,
            selected_ids=selected_ids,
            retry_count=retry_count,
            run_dir=shared_run_dir,
        )
        if rc != 0:
            overall_rc = rc

    return overall_rc


def main() -> None:
    sys.exit(asyncio.run(main_async()))


if __name__ == "__main__":
    main()
