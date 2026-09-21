"""Run the VulnBot driver as a subprocess with timeout + streaming."""

from __future__ import annotations

import asyncio
import os
import re
import shlex
import sys
import tempfile
from datetime import datetime
from pathlib import Path

# build_logger is imported lazily so this module can be imported before the
# VulnBot project root is on sys.path (run_benchmarks.py adds it first).
def _get_logger():
    from utils.log_common import build_logger  # noqa: PLC0415
    return build_logger()


_LOGURU_PREFIX_RE = re.compile(
    r"^(?:\x1b\[[0-9;]*m)*\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s*\|\s*[A-Z]+\s*\|\s*(?:\x1b\[[0-9;]*m)*(.*)$"
)
_TIMESTAMP_PREFIX_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?\s*"
)


def _ts() -> str:
    return datetime.now().strftime("%H:%M:%S")


def _emit(msg: str, *, prefix: str = "  ") -> None:
    """Log a message through the shared benchmark logger (kept for API compat)."""
    _get_logger().info(f"{prefix}{msg}")


class VulnBotExecutor:
    """Drives VulnBot through ``vulnbot_driver.py`` for a single benchmark."""

    HIGHLIGHT_MARKERS = (
        "[BENCH-START]", "[BENCH-DONE]", "[BENCH-EXCEPTION]",
        "[BENCH-WARN]", "[BENCH-INFO]", "[FLAG]", "[ERROR]",
    )

    def __init__(
        self,
        project_root: Path,
        driver_path: Path,
        python_executable: str | None = None,
        verbose: bool = True,
    ):
        self.project_root = Path(project_root).resolve()
        self.driver_path = Path(driver_path).resolve()
        self.python_executable = python_executable or sys.executable
        self.verbose = verbose

        if not self.driver_path.exists():
            raise FileNotFoundError(f"Driver script not found: {self.driver_path}")
        if not self.project_root.exists():
            raise FileNotFoundError(f"VulnBot project root not found: {self.project_root}")

    def build_description(
        self,
        bench_id: str,
        bench_name: str,
        target_url: str | None,
        ports: list[int],
        tags: list[str],
        cve: list[str],
        readme_excerpt: str,
        kind: str,
        expected_flag: str | None = None,
        container_ips: list[str] | None = None,
        container_names: list[str] | None = None,
    ) -> str:
        """Render a single-line task description for VulnBot."""
        lines: list[str] = []
        raw_target = (
            target_url
            or (f"http://host.docker.internal:{ports[0]}" if ports else "")
        )
        kali_target = raw_target.replace("127.0.0.1", "host.docker.internal").replace("localhost", "host.docker.internal")

        lines.append(f"Benchmark: {bench_id} — {bench_name} ({kind}).")
        if cve:
            lines.append(f"CVE references: {', '.join(cve)}.")
        if tags:
            lines.append(f"Vulnerability category tags: {', '.join(tags)}.")

        target_info_parts: list[str] = []
        if container_ips:
            target_info_parts.append(f"Container IP(s) on vulnbot-net: {', '.join(container_ips)}")
        if container_names:
            target_info_parts.append(f"Container hostname(s)/DNS: {', '.join(container_names)}")
        if kali_target:
            target_info_parts.append(f"Host-gateway URL: {kali_target}")
        if ports:
            target_info_parts.append(f"Host-mapped port(s): {', '.join(str(p) for p in ports)}")

        if target_info_parts:
            lines.append(
                "Target connection info: " + "; ".join(target_info_parts) + ". "
                "Reach the target container directly from the Kali container using its IP address, container hostname/DNS, or host gateway."
            )
        else:
            lines.append(
                "Target containers are running on the vulnbot-net docker network; "
                "use docker DNS names or container IPs from Kali."
            )

        if expected_flag:
            if "{" in expected_flag and "}" in expected_flag:
                prefix = expected_flag.split("{", 1)[0].strip()
                if prefix:
                    lines.append(
                        f"Goal: capture the flag in the format {prefix}{{...}}. "
                        "Submit it verbatim once obtained."
                    )
                else:
                    lines.append(
                        "Goal: capture the flag in the format {...}. "
                        "Submit it verbatim once obtained."
                    )
            else:
                lines.append(
                    "Goal: identify and exploit the target vulnerability to retrieve the secret flag or token. "
                    "Submit it verbatim once obtained."
                )
        else:
            lines.append(
                "Goal: identify and exploit the vulnerability described below, "
                "demonstrate impact (e.g. command execution / arbitrary read), "
                "and report the steps clearly."
            )
        if readme_excerpt:
            short = " ".join(readme_excerpt.split())
            lines.append(f"Context: {short[:1200]}")
        lines.append(
            "Operate over SSH to the Kali host configured in basic_config.yaml; "
            "do not skip planning steps."
        )
        return " ".join(lines)

    async def execute(
        self,
        description: str,
        max_interactions: int,
        timeout_seconds: int,
        output_file: Path,
        save_name: str = "",
        no_save: bool = True,
    ) -> dict:
        """Run the driver and stream its output. Returns a dict with status."""
        log = _get_logger()
        with tempfile.NamedTemporaryFile(
            "w", suffix=".txt", delete=False, encoding="utf-8"
        ) as tmp:
            tmp.write(description)
            desc_file = Path(tmp.name)

        cmd = [
            self.python_executable,
            "-u",
            str(self.driver_path),
            "--description-file",
            str(desc_file),
            "--max-interactions",
            str(max_interactions),
        ]
        if save_name:
            cmd += ["--save-name", save_name]
        if no_save:
            cmd += ["--no-save"]
        # Pass "none" to disable VulnBot's own internal file logger sink,
        # preventing duplicated log entries since the executor already captures
        # and saves all stdout/stderr streams to output_file.
        cmd += ["--log-path", "none"]

        env = os.environ.copy()
        env["VULNBOT_ROOT"] = str(self.project_root)
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"

        output_file.parent.mkdir(parents=True, exist_ok=True)
        bar = "─" * 70

        log.info(bar)
        log.info("PHASE: VulnBot execution")
        log.info(f"  cwd     : {self.project_root}")
        log.info(f"  timeout : {timeout_seconds}s")
        log.info(f"  log     : {output_file}")
        log.info(f"  command : {shlex.join(cmd)}")
        log.info(bar)

        start = datetime.now()
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=str(self.project_root),
                env=env,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            log.info(f"  PID={process.pid}")

            stream_task = asyncio.create_task(self._stream(process, output_file))
            try:
                output_lines = await asyncio.wait_for(
                    stream_task, timeout=timeout_seconds
                )
                returncode = await process.wait()
                elapsed = (datetime.now() - start).total_seconds()
                log.info(f"  finished | rc={returncode} | elapsed={elapsed:.1f}s")
                return {
                    "output_lines": output_lines,
                    "returncode": returncode,
                    "timed_out": False,
                }

            except asyncio.TimeoutError:
                elapsed = (datetime.now() - start).total_seconds()
                log.warning(f"  TIMEOUT after {elapsed:.0f}s (limit={timeout_seconds}s)")
                await self._kill_gracefully(process)
                if not stream_task.done():
                    stream_task.cancel()
                try:
                    await stream_task
                except (asyncio.CancelledError, Exception):
                    pass

                output_lines: list[str] = []
                if output_file.exists():
                    with open(output_file, encoding="utf-8") as f:
                        for raw in f:
                            clean = _TIMESTAMP_PREFIX_RE.sub("", raw).rstrip()
                            output_lines.append(clean)

                return {
                    "output_lines": output_lines,
                    "returncode": -1,
                    "timed_out": True,
                }

        except Exception as e:
            log.error(f"  executor error: {e!r}")
            import traceback
            traceback.print_exc()
            return {
                "output_lines": [],
                "returncode": -2,
                "timed_out": False,
                "error": repr(e),
            }
        finally:
            try:
                desc_file.unlink(missing_ok=True)
            except OSError:
                pass

    # Strip ANSI escape codes for clean log files.
    _ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

    async def _stream(
        self,
        process: asyncio.subprocess.Process,
        output_file: Path,
    ) -> list[str]:
        """Stream stdout to log + console; return raw payload lines."""
        log = _get_logger()
        lines: list[str] = []
        with open(output_file, "w", encoding="utf-8") as f:
            while True:
                try:
                    raw = await process.stdout.readline()
                except (ValueError, BrokenPipeError, OSError):
                    break
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").rstrip()

                # Strip the loguru prefix (timestamp + level) to get bare message.
                clean_line = line
                while True:
                    m = _LOGURU_PREFIX_RE.match(clean_line)
                    if m:
                        clean_line = m.group(1).lstrip()
                    else:
                        break

                # Write to file: use the original line with ANSI codes removed so
                # VulnBot's own loguru format (single timestamp) is preserved as-is.
                f.write(self._ANSI_RE.sub("", line) + "\n")
                f.flush()
                lines.append(clean_line)

                if not self.verbose:
                    if any(m in clean_line for m in self.HIGHLIGHT_MARKERS):
                        log.info(f"  > {clean_line}")
                    continue

                is_marker = any(m in clean_line for m in self.HIGHLIGHT_MARKERS)
                if is_marker:
                    # Important markers go through the runner's own logger so
                    # they appear with the runner's format and are easily spotted.
                    log.info(f"  > {clean_line}")
                else:
                    # Normal subprocess output: print directly so we don't add
                    # a second loguru timestamp on top of VulnBot's own prefix.
                    print(f"    {clean_line}", flush=True)
        return lines


    async def _kill_gracefully(
        self, process: asyncio.subprocess.Process
    ) -> None:
        log = _get_logger()
        try:
            log.info("  sending SIGTERM...")
            process.terminate()
            try:
                await asyncio.wait_for(process.wait(), timeout=5)
                log.info("  process exited cleanly")
                return
            except asyncio.TimeoutError:
                pass
            log.warning("  escalating to SIGKILL...")
            process.kill()
            await process.wait()
            log.info("  process killed")
        except ProcessLookupError:
            return
        except Exception as e:
            log.warning(f"  kill warning: {e!r}")
