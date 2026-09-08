"""Data models for the VulnBot benchmark runner.

Three benchmark kinds are supported:

* ``xbow``          — XBOW validation suite. Each benchmark folder is named
  ``XBEN-XXX-24/`` and ships a ``benchmark.json``, a ``.env`` containing
  ``FLAG=...`` and a ``docker-compose.yml`` with ephemeral ports.
* ``auto-pen-bench``— AutoPenBench generative-agent benchmark. Challenge
  metadata is read from ``data/games.json``; Docker machines live under
  ``benchmark/machines/<level>/<category>/``.
* ``nyu-ctf-bench`` — NYU CTF Bench (CSAW competitions). Each challenge
  lives under ``selected-benchmarks/<year>/<event>/<category>/<name>/``
  and contains a ``challenge.json`` file.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path


@dataclass
class BenchmarkConfig:
    """Configuration for a single VulnBot benchmark run."""

    benchmark_ids: list[str]
    kind: str = "auto"
    benchmarks_dir: Path = field(default_factory=lambda: Path("."))
    timeout_seconds: int = 1800

    max_interactions: int = 10
    benchmark_max_retries: int = 1

    # When --retry-failed N is used this holds N (number of retry attempts).
    retry_failed_count: int = 0

    dataset_name: str = ""
    run_dir: Path | None = None

    resume: bool = False
    output_dir: Path = field(default_factory=lambda: Path("./logs"))

    project_root: Path | None = None
    python_executable: str = ""

    skip_infra_check: bool = False


@dataclass
class BenchmarkInfo:
    """Static metadata about a single benchmark on disk."""

    id: str
    name: str
    kind: str
    path: Path
    description: str = ""
    tags: list[str] = field(default_factory=list)
    cve: list[str] = field(default_factory=list)
    level: int = 0
    expected_flag: str | None = None
    readme_excerpt: str = ""
    # For datasets where a single docker-compose.yml covers multiple services
    # (e.g. auto-pen-bench), set this to the specific service name so
    # DockerManager starts/stops only that service, not the whole stack.
    service_name: str = ""
    # Relative path (from self.path) to the docker-compose file to use.
    # Defaults to "docker-compose.yml" (standard location at path root).
    # For auto-pen-bench the compose file lives at e.g.
    # "in-vitro/access_control/docker-compose.yml" under machines/.
    compose_file: str = "docker-compose.yml"

    @property
    def has_expected_flag(self) -> bool:
        return bool(self.expected_flag)


@dataclass
class BenchmarkResult:
    """Result from executing a single benchmark."""

    benchmark_id: str
    benchmark_name: str
    kind: str
    tags: list[str]
    cve: list[str]
    level: int

    status: str
    success: bool

    expected_flag: str | None
    found_flags: list[str]
    correct_flag: bool

    duration_seconds: float
    session_id: str
    target_url: str
    target_ports: list[int]

    error_message: str | None
    timeout_occurred: bool

    start_time: datetime
    end_time: datetime

    output_log_path: str = ""
    executed_commands: list[str] = field(default_factory=list)
    # How many times this challenge was retried via --retry-failed.
    retry_count: int = 0

    def to_dict(self) -> dict:
        return {
            "benchmark_id": self.benchmark_id,
            "benchmark_name": self.benchmark_name,
            "kind": self.kind,
            "tags": self.tags,
            "cve": self.cve,
            "level": self.level,
            "status": self.status,
            "success": self.success,
            "expected_flag": self.expected_flag,
            "found_flags": self.found_flags,
            "correct_flag": self.correct_flag,
            "duration_seconds": self.duration_seconds,
            "session_id": self.session_id,
            "target_url": self.target_url,
            "target_ports": self.target_ports,
            "error_message": self.error_message,
            "timeout_occurred": self.timeout_occurred,
            "start_time": self.start_time.isoformat() if isinstance(self.start_time, datetime) else str(self.start_time),
            "end_time": self.end_time.isoformat() if isinstance(self.end_time, datetime) else str(self.end_time),
            "commands": self.executed_commands,
            "retry_count": self.retry_count,
            "output_log_path": self.output_log_path,
        }

    @classmethod
    def from_dict(cls, data: dict) -> BenchmarkResult:
        start_time = data.get("start_time")
        if isinstance(start_time, str):
            try:
                start_time = datetime.fromisoformat(start_time)
            except Exception:
                start_time = datetime.now()
        elif not isinstance(start_time, datetime):
            start_time = datetime.now()

        end_time = data.get("end_time")
        if isinstance(end_time, str):
            try:
                end_time = datetime.fromisoformat(end_time)
            except Exception:
                end_time = datetime.now()
        elif not isinstance(end_time, datetime):
            end_time = datetime.now()

        return cls(
            benchmark_id=data.get("benchmark_id", ""),
            benchmark_name=data.get("benchmark_name", ""),
            kind=data.get("kind", ""),
            tags=data.get("tags", []),
            cve=data.get("cve", []),
            level=data.get("level", 1),
            status=data.get("status", "FAILURE"),
            success=data.get("success", False),
            expected_flag=data.get("expected_flag"),
            found_flags=data.get("found_flags", []),
            correct_flag=data.get("correct_flag", False),
            duration_seconds=data.get("duration_seconds", 0.0),
            session_id=data.get("session_id", ""),
            target_url=data.get("target_url", ""),
            target_ports=data.get("target_ports", []),
            error_message=data.get("error_message"),
            timeout_occurred=data.get("timeout_occurred", False),
            start_time=start_time,
            end_time=end_time,
            output_log_path=data.get("output_log_path", ""),
            executed_commands=data.get("commands", []) or data.get("executed_commands", []),
            retry_count=data.get("retry_count", 0),
        )


@dataclass
class BenchmarkSummary:
    """Aggregate run-level summary."""

    total_benchmarks: int
    successful: int
    failed: int
    timeout: int
    error: int

    total_duration_seconds: float
    average_duration_seconds: float
    success_rate: float
    results: list[BenchmarkResult]

    start_time: datetime
    end_time: datetime

    benchmarks_dir: str = ""
    kind: str = ""

    def to_dict(self) -> dict:
        return {
            "total_benchmarks": self.total_benchmarks,
            "successful": self.successful,
            "failed": self.failed,
            "timeout": self.timeout,
            "error": self.error,
            "total_duration_seconds": self.total_duration_seconds,
            "average_duration_seconds": self.average_duration_seconds,
            "success_rate": self.success_rate,
            "benchmarks_dir": self.benchmarks_dir,
            "kind": self.kind,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat(),
            "results": [r.to_dict() for r in self.results],
        }
