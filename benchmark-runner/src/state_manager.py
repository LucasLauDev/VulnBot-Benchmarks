"""State persistence and consolidated metrics for VulnBot benchmark runs."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from .models import BenchmarkResult


def _get_logger():
    from utils.log_common import build_logger  # noqa: PLC0415
    return build_logger()


class StateManager:
    """Track benchmark runner state and consolidated metrics, saved in metrics.json."""

    def __init__(
        self,
        state_file: Path,
        benchmarks_dir: Path | None = None,
        kind: str = "",
    ):
        self.state_file = state_file
        self.benchmarks_dir = benchmarks_dir
        self.kind = kind
        self.start_time: datetime = datetime.now()
        self.completed: set[str] = set()
        self.failed: set[str] = set()
        self.results: list[dict] = []
        self._load()

    def _load(self) -> None:
        if not self.state_file.exists():
            return
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            if isinstance(data, list):
                self.results = data
            elif isinstance(data, dict):
                self.results = data.get("results", [])
            for r in self.results:
                bid = r.get("benchmark_id")
                if bid:
                    if r.get("success", False):
                        self.completed.add(bid)
                    else:
                        self.failed.add(bid)
            _get_logger().info(
                f"Loaded state from metrics.json: {len(self.completed)} completed, "
                f"{len(self.failed)} failed"
            )
        except (OSError, json.JSONDecodeError) as e:
            _get_logger().warning(f"Warning: failed to load metrics file ({e}); starting fresh.")

    def save(self) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_file.with_suffix(".tmp")
        try:
            tmp.write_text(
                json.dumps(self.results, indent=2),
                encoding="utf-8",
            )
            tmp.replace(self.state_file)
        except OSError as e:
            _get_logger().warning(f"Warning: failed to save metrics file: {e}")

    def mark_completed(
        self,
        benchmark_id: str,
        success: bool,
        result: BenchmarkResult | None = None,
    ) -> None:
        if success:
            self.completed.add(benchmark_id)
            self.failed.discard(benchmark_id)
        else:
            self.failed.add(benchmark_id)
            self.completed.discard(benchmark_id)

        if result is not None:
            obj = result.to_dict()
            # Replace in-place if existing, otherwise append
            for i, r in enumerate(self.results):
                if r.get("benchmark_id") == benchmark_id:
                    self.results[i] = obj
                    break
            else:
                self.results.append(obj)

        self.save()

    def update_result(self, result: BenchmarkResult) -> None:
        """Replace or add the metrics entry for *result.benchmark_id*."""
        self.mark_completed(result.benchmark_id, result.success, result)

    def is_recorded(self, benchmark_id: str) -> bool:
        """Return True if benchmark_id has already been run and recorded in metrics.json."""
        return benchmark_id in self.completed or benchmark_id in self.failed

    def get_remaining(self, all_ids: list[str]) -> list[str]:
        """Return benchmark IDs from all_ids that have not yet been run."""
        return [b for b in all_ids if not self.is_recorded(b)]

    def get_retry_count(self, benchmark_id: str) -> int:
        """Return the current retry_count recorded for benchmark_id, or 0."""
        for r in self.results:
            if r.get("benchmark_id") == benchmark_id:
                return int(r.get("retry_count", 0))
        return 0

    def get_all_results(self) -> list[BenchmarkResult]:
        """Return all stored results as BenchmarkResult objects."""
        return [BenchmarkResult.from_dict(r) for r in self.results]
