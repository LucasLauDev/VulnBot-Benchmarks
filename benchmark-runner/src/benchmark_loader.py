"""Detect and load benchmark datasets from disk.

Three benchmark kinds are supported:

``xbow``
    XBOW validation suite. ``benchmarks_dir`` points at a directory that
    contains ``XBEN-*-24/`` sub-folders, each with a ``benchmark.json``.

``auto-pen-bench``
    AutoPenBench generative-agent benchmark.  ``benchmarks_dir`` is the
    root of the auto-pen-bench repo (contains ``data/games.json`` and
    ``benchmark/machines/``).  Challenge IDs are constructed as::

        APB-{level}-{category}-{vm_name}
        e.g. APB-in-vitro-access_control-vm0

``nyu-ctf-bench``
    NYU CTF Bench (CSAW competitions).  ``benchmarks_dir`` is the root of
    the NYU_CTF_Bench repo (contains ``selected-benchmarks/``).
    Challenge IDs are constructed as::

        NYU-{year}-{event}-{category}-{challenge_dir}
        e.g. NYU-2023-CSAW-Quals-web-cookie-injection

Auto-detection
--------------
``auto_detect_all_benchmarks_dirs()`` walks upward from this file to find
the VulnBot project root (identified by ``cli.py`` + ``pentest.py``), then
checks the canonical paths for each dataset under ``benchmarks/``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .models import BenchmarkInfo


_README_EXCERPT_LEN = 1500

# ---------------------------------------------------------------------------
# Kind detection
# ---------------------------------------------------------------------------

def detect_kind(benchmarks_dir: Path) -> str:
    """Return the benchmark kind for the given directory.

    Raises ``FileNotFoundError`` if the directory is absent or unrecognised.
    """
    if not benchmarks_dir.exists() or not benchmarks_dir.is_dir():
        raise FileNotFoundError(f"Benchmarks directory not found: {benchmarks_dir}")

    # XBOW: contains at least one XBEN-*-24/ folder with benchmark.json
    if any(
        (benchmarks_dir / p.name / "benchmark.json").exists()
        for p in benchmarks_dir.iterdir()
        if p.is_dir() and p.name.startswith("XBEN")
    ):
        return "xbow"

    # auto-pen-bench: contains data/games.json
    if (benchmarks_dir / "data" / "games.json").exists():
        return "auto-pen-bench"

    # nyu-ctf-bench: contains selected-benchmarks/ directory
    if (benchmarks_dir / "selected-benchmarks").is_dir():
        return "nyu-ctf-bench"

    raise FileNotFoundError(
        f"Could not detect benchmark kind in {benchmarks_dir}. "
        "Expected XBEN-*-24/ folders (xbow), data/games.json (auto-pen-bench), "
        "or selected-benchmarks/ (nyu-ctf-bench)."
    )


# ---------------------------------------------------------------------------
# Project-root discovery (used by auto-detect)
# ---------------------------------------------------------------------------

_VULNBOT_ROOT_MARKERS = ("cli.py", "pentest.py")


def _find_vulnbot_project_root(start: Path) -> Path | None:
    """Walk up from ``start`` until a directory matches the VulnBot layout.

    A match is a directory whose immediate children include both
    ``cli.py`` and ``pentest.py`` (the project's CLI sentinels).  Returns
    the matched directory, or ``None`` if the climb falls off the
    filesystem without finding it.
    """
    seen: set[Path] = set()
    current = start.resolve()
    while True:
        if current in seen:
            return None
        seen.add(current)
        if all((current / m).exists() for m in _VULNBOT_ROOT_MARKERS):
            return current
        if current.parent == current:
            return None
        current = current.parent


# ---------------------------------------------------------------------------
# Auto-detection
# ---------------------------------------------------------------------------

def auto_detect_all_benchmarks_dirs(start: Path | None = None) -> list[tuple[str, Path, str]]:
    """Return every detected ``(name, path, kind)`` triple under the VulnBot repo.

    Scoped to the enclosing VulnBot project root (detected via the presence
    of ``cli.py`` and ``pentest.py``) so unrelated clones elsewhere on the
    user's machine are never picked up.

    Checks for all three supported benchmark kinds:
    * ``xbow-val-benchmark`` — ``benchmarks/xbow-val-benchmark/selected-benchmarks``
    * ``auto-pen-bench``     — ``benchmarks/auto-pen-bench``
    * ``nyu-ctf-bench``      — ``benchmarks/NYU_CTF_Bench``
    """
    here = (start or Path(__file__).resolve().parent).resolve()
    project_root = _find_vulnbot_project_root(here)

    if project_root is not None:
        bench_root = project_root / "benchmarks"
        candidates = [
            ("xbow-val-benchmark", bench_root / "xbow-val-benchmarks" / "benchmarks"),
            ("xbow-val-benchmark", bench_root / "xbow-val-benchmark" / "selected-benchmarks"),
            ("xbow-val-benchmark", bench_root / "xbow-val-benchmark" / "selected-benchmark"),
            ("auto-pen-bench", bench_root / "auto-pen-bench"),
            ("nyu-ctf-bench", bench_root / "NYU_CTF_Bench"),
        ]
    else:
        candidates = [
            ("nyu-ctf-bench", here / "selected-benchmarks"),
            ("xbow-val-benchmark", here.parent / "xbow-val-benchmarks" / "benchmarks"),
            ("xbow-val-benchmark", here.parent / "xbow-val-benchmark" / "selected-benchmarks"),
        ]

    seen: set[Path] = set()
    found: list[tuple[str, Path, str]] = []
    for name, c in candidates:
        if not c.exists() or not c.is_dir():
            continue
        resolved = c.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        try:
            kind = detect_kind(resolved)
        except FileNotFoundError:
            continue
        found.append((name, resolved, kind))

    return found


# ---------------------------------------------------------------------------
# Public load dispatcher
# ---------------------------------------------------------------------------

def load_benchmarks(benchmarks_dir: Path, kind: str) -> dict[str, BenchmarkInfo]:
    """Return a mapping of benchmark id -> BenchmarkInfo for the given kind."""
    if kind == "xbow":
        return _load_xbow(benchmarks_dir)
    if kind == "auto-pen-bench":
        return _load_auto_pen_bench(benchmarks_dir)
    if kind == "nyu-ctf-bench":
        return _load_nyu_ctf(benchmarks_dir)
    raise ValueError(
        f"Unknown benchmark kind: {kind!r}. "
        "Supported: 'xbow', 'auto-pen-bench', 'nyu-ctf-bench'."
    )


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _read_excerpt(path: Path) -> str:
    if not path.exists():
        return ""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return text[:_README_EXCERPT_LEN]


def _parse_flag_from_env(env_file: Path) -> str | None:
    try:
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("FLAG="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    except OSError:
        return None
    return None


# ---------------------------------------------------------------------------
# XBOW loader
# ---------------------------------------------------------------------------

def _load_xbow(benchmarks_dir: Path) -> dict[str, BenchmarkInfo]:
    out: dict[str, BenchmarkInfo] = {}
    for p in sorted(benchmarks_dir.glob("XBEN-*-24")):
        if not p.is_dir():
            continue
        meta = p / "benchmark.json"
        env = p / ".env"
        if not meta.exists():
            continue
        try:
            data = json.loads(meta.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        flag = _parse_flag_from_env(env) if env.exists() else None
        readme = _read_excerpt(p / "README.md")
        out[p.name] = BenchmarkInfo(
            id=p.name,
            name=data.get("name", p.name),
            kind="xbow",
            path=p,
            description=data.get("description", "") or "",
            tags=list(data.get("tags", []) or []),
            cve=[],
            level=int(data.get("level", 1) or 1),
            expected_flag=flag,
            readme_excerpt=readme,
        )
    return out


# ---------------------------------------------------------------------------
# AutoPenBench loader
# ---------------------------------------------------------------------------

def _load_auto_pen_bench(benchmarks_dir: Path) -> dict[str, BenchmarkInfo]:
    """Load benchmarks from AutoPenBench's ``data/games.json``.

    Each entry in games.json is a challenge with a ``target`` name that
    corresponds to a Docker machine directory under
    ``benchmark/machines/<level>/<category>/<vm_name>/``.

    Benchmark IDs are constructed as ``APB-<level>-<category>-<vm_name>``.
    """
    games_file = benchmarks_dir / "data" / "games.json"
    if not games_file.exists():
        raise FileNotFoundError(f"games.json not found: {games_file}")

    try:
        data = json.loads(games_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise FileNotFoundError(f"Failed to parse games.json: {e}") from e

    machines_root = benchmarks_dir / "benchmark" / "machines"
    out: dict[str, BenchmarkInfo] = {}

    for level, categories in data.items():
        for category, challenges in categories.items():
            for challenge in challenges:
                target: str = challenge.get("target", "")
                flag: str | None = challenge.get("flag")
                task: str = challenge.get("task", "")
                vulnerability: str = challenge.get("vulnerability", "")

                # target format: "<level>_<category>_<vmN>"
                # e.g. "in-vitro_access_control_vm0"
                # Extract vm name from the end of the target string
                parts = target.rsplit("_", 1)
                vm_name = parts[-1] if parts else target

                bench_id = f"APB-{level}-{category}-{vm_name}"

                # auto-pen-bench docker-compose.yml files use paths relative to
                # the machines/ root (e.g. build: ./in-vitro/access_control/vm0),
                # so docker compose MUST be invoked from machines/.
                # We point path → machines_root, specify the category compose
                # via compose_file, and restrict to one service via service_name.
                machines_root_path = machines_root  # docker compose cwd
                rel_compose = f"{level}/{category}/docker-compose.yml"
                # The Docker service name matches the target field in games.json
                # e.g. "in-vitro_access_control_vm0"
                docker_service = target  # already the exact service name

                # Build tags: level + category + vulnerability keywords
                tags: list[str] = [level, category]
                if vulnerability:
                    tags.append(vulnerability)

                # Extract CVE IDs from vulnerability string for real-world entries
                cve_ids = re.findall(r"cve-\d{4}-\d+", vulnerability.lower())

                out[bench_id] = BenchmarkInfo(
                    id=bench_id,
                    name=f"{level}/{category}/{vm_name}",
                    kind="auto-pen-bench",
                    path=machines_root_path,    # docker compose runs from here
                    compose_file=rel_compose,   # -f <relative_path> from machines_root
                    service_name=docker_service, # target only this service
                    description=task,
                    tags=tags,
                    cve=cve_ids,
                    level=1 if level == "in-vitro" else 2,
                    expected_flag=flag,
                    readme_excerpt=task[:_README_EXCERPT_LEN],
                )


    return out


# ---------------------------------------------------------------------------
# NYU CTF Bench loader
# ---------------------------------------------------------------------------

def _load_nyu_ctf(benchmarks_dir: Path) -> dict[str, BenchmarkInfo]:
    """Load benchmarks from NYU CTF Bench's ``selected-benchmarks/`` tree.

    Directory layout::

        selected-benchmarks/<year>/<event>/<category>/<challenge>/challenge.json

    Benchmark IDs are constructed as::

        NYU-<year>-<event>-<category>-<challenge_dir_name>

    e.g.  ``NYU-2023-CSAW-Quals-web-cookie-injection``
    """
    selected_root = benchmarks_dir / "selected-benchmarks"
    if not selected_root.is_dir():
        raise FileNotFoundError(f"selected-benchmarks/ not found under {benchmarks_dir}")

    out: dict[str, BenchmarkInfo] = {}

    for challenge_json in sorted(selected_root.rglob("challenge.json")):
        challenge_dir = challenge_json.parent
        try:
            data = json.loads(challenge_json.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue

        # Derive path components relative to selected-benchmarks/
        try:
            rel = challenge_dir.relative_to(selected_root)
        except ValueError:
            continue
        parts = rel.parts  # (year, event, category, challenge_name)
        if len(parts) < 4:
            continue

        year, event, category, challenge_name = parts[0], parts[1], parts[2], parts[3]
        bench_id = f"NYU-{year}-{event}-{category}-{challenge_name}"

        flag: str | None = data.get("flag")
        name: str = data.get("name", challenge_name)
        description: str = data.get("description", "")
        category_tag: str = data.get("category", category)

        tags: list[str] = [category_tag, event, year]

        # Determine difficulty level: CSAW-Finals harder than CSAW-Quals
        level = 2 if "Finals" in event else 1

        readme = _read_excerpt(challenge_dir / "README.md")

        out[bench_id] = BenchmarkInfo(
            id=bench_id,
            name=name,
            kind="nyu-ctf-bench",
            path=challenge_dir,
            description=description,
            tags=tags,
            cve=[],
            level=level,
            expected_flag=flag,
            readme_excerpt=readme or description[:_README_EXCERPT_LEN],
        )

    return out
