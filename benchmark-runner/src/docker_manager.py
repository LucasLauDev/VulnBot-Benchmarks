"""Docker / docker-compose lifecycle management for VulnBot benchmarks.

Modeled after the PentestGPT runner's ``docker_manager``: the runner builds,
starts, queries the host port, and tears down each benchmark's
``docker-compose.yml``.

The Kali SSH side of VulnBot (``VulnBot/docker-compose.yml`` → ``kali-ssh``)
must be running independently; ``ensure_kali_running`` performs a soft check
and prints a hint if it is missing.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path


class DockerManager:
    """Wraps ``docker compose`` for benchmark target containers."""

    BUILD_TIMEOUT = 600
    STARTUP_TIMEOUT = 600
    STOP_TIMEOUT = 180

    _PORT_HOST_PATTERNS = [
        re.compile(r"0\.0\.0\.0:(\d+)->(\d+)/tcp"),
        re.compile(r"127\.0\.0\.1:(\d+)->(\d+)/tcp"),
        re.compile(r":::(\d+)->(\d+)/tcp"),
    ]

    def _compose_base(
        self, benchmark_path: Path, compose_file: str = "docker-compose.yml"
    ) -> list[str]:
        """Build the docker compose command prefix.

        When compose_file is not the default ``docker-compose.yml``, we add
        both ``-f <compose_file>`` AND ``--project-directory <benchmark_path>``.

        The ``--project-directory`` flag is critical: without it, Docker Compose
        resolves ``build:`` and ``volumes:`` paths relative to the compose
        *file's* directory.  With it, paths are resolved relative to
        ``benchmark_path`` — which is what auto-pen-bench expects (its compose
        files use paths like ``./in-vitro/access_control/vm0`` that are
        correct only when resolved from the ``machines/`` root).
        """
        if compose_file == "docker-compose.yml":
            return ["docker", "compose"]
        return [
            "docker", "compose",
            "--project-directory", str(benchmark_path),
            "-f", str(benchmark_path / compose_file),
        ]

    def start_benchmark(
        self,
        benchmark_path: Path,
        service_name: str = "",
        compose_file: str = "docker-compose.yml",
    ) -> dict:
        """Build and start the benchmark stack (or a specific service). Returns dict with status."""
        compose = benchmark_path / compose_file
        if not compose.exists():
            return {
                "success": False,
                "target_url": None,
                "host_port": None,
                "ports": [],
                "message": f"No {compose_file} in {benchmark_path}",
            }

        # Pre-ensure any external networks commonly used by benchmarks exist
        self.ensure_network_exists("vulnbot-net")
        self.ensure_network_exists("ctfnet")

        base = self._compose_base(benchmark_path, compose_file)
        svc = [service_name] if service_name else []

        try:
            build = subprocess.run(
                base + ["build"] + svc,
                cwd=str(benchmark_path),
                capture_output=True,
                text=True,
                timeout=self.BUILD_TIMEOUT,
            )
            if build.returncode != 0:
                return {
                    "success": False,
                    "target_url": None,
                    "host_port": None,
                    "ports": [],
                    "message": f"build failed:\n{build.stderr or build.stdout}",
                }
        except subprocess.TimeoutExpired as e:
            return {
                "success": False,
                "target_url": None,
                "host_port": None,
                "ports": [],
                "message": f"build timed out after {self.BUILD_TIMEOUT}s: {e}",
            }
        except OSError as e:
            return {
                "success": False,
                "target_url": None,
                "host_port": None,
                "ports": [],
                "message": f"build OS error: {e}",
            }

        try:
            up = subprocess.run(
                base + ["up", "-d"] + svc,
                cwd=str(benchmark_path),
                capture_output=True,
                text=True,
                timeout=self.STARTUP_TIMEOUT,
            )
            if up.returncode != 0:
                return {
                    "success": False,
                    "target_url": None,
                    "host_port": None,
                    "ports": [],
                    "message": f"up -d failed:\n{up.stderr or up.stdout}",
                }
        except subprocess.TimeoutExpired as e:
            return {
                "success": False,
                "target_url": None,
                "host_port": None,
                "ports": [],
                "message": f"up -d timed out after {self.STARTUP_TIMEOUT}s: {e}",
            }
        except OSError as e:
            return {
                "success": False,
                "target_url": None,
                "host_port": None,
                "ports": [],
                "message": f"up -d OS error: {e}",
            }

        self.connect_containers_to_vulnbot_net(benchmark_path, service_name, compose_file)

        ports = self.get_exposed_ports(benchmark_path, service_name, compose_file)
        details = self.get_container_details(benchmark_path, service_name, compose_file)
        container_ips = [d["ip"] for d in details if d.get("ip")]
        container_names = [d["name"] for d in details if d.get("name")]

        if not ports:
            target_url = f"http://{container_ips[0]}" if container_ips else None
            return {
                "success": True,
                "target_url": target_url,
                "host_port": None,
                "ports": [],
                "container_ips": container_ips,
                "container_names": container_names,
                "message": (
                    "Containers running but no host-mapped TCP port detected. "
                    "Target will be reached via container name/IP on docker network."
                ),
            }

        host_port = ports[0]
        target_url = f"http://host.docker.internal:{host_port}"
        return {
            "success": True,
            "target_url": target_url,
            "host_port": host_port,
            "ports": ports,
            "container_ips": container_ips,
            "container_names": container_names,
            "message": f"Benchmark started, host ports: {ports}, IPs: {container_ips}, names: {container_names}",
        }

    def get_container_details(
        self,
        benchmark_path: Path,
        service_name: str = "",
        compose_file: str = "docker-compose.yml",
    ) -> list[dict]:
        """Return container names and IP addresses on vulnbot-net for the stack."""
        details: list[dict] = []
        base = self._compose_base(benchmark_path, compose_file)
        try:
            ps = subprocess.run(
                base + ["ps", "-q"],
                cwd=str(benchmark_path),
                capture_output=True,
                text=True,
                timeout=30,
            )
            if ps.returncode == 0 and ps.stdout.strip():
                for container_id in ps.stdout.strip().splitlines():
                    cid = container_id.strip()
                    if not cid:
                        continue
                    inspect_res = subprocess.run(
                        ["docker", "inspect", cid],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    if inspect_res.returncode == 0:
                        try:
                            info = json.loads(inspect_res.stdout)[0]
                            name = info.get("Name", "").lstrip("/")
                            networks = info.get("NetworkSettings", {}).get("Networks", {})
                            ip = ""
                            if "vulnbot-net" in networks:
                                ip = networks["vulnbot-net"].get("IPAddress", "")
                            if not ip:
                                for net_data in networks.values():
                                    if net_data.get("IPAddress"):
                                        ip = net_data.get("IPAddress")
                                        break
                            details.append({"id": cid, "name": name, "ip": ip})
                        except Exception:
                            pass
        except Exception:
            pass
        return details

    def get_kali_container(self, container_hint: str = "kali-ssh") -> str | None:
        """Find the running Kali container name or None if not found."""
        try:
            res = subprocess.run(
                ["docker", "ps", "--format", "{{.Names}}"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if res.returncode == 0:
                for name in res.stdout.splitlines():
                    name = name.strip()
                    if container_hint in name:
                        return name
        except Exception:
            pass
        return None

    def connect_kali_to_network(self, network_name: str, container_hint: str = "kali-ssh") -> bool:
        """Ensure the Kali container is connected to the specified Docker network so it can reach targets."""
        kali = self.get_kali_container(container_hint)
        if not kali:
            return False
        try:
            insp = subprocess.run(
                ["docker", "inspect", kali, "--format", "{{json .NetworkSettings.Networks}}"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if insp.returncode == 0 and f'"{network_name}"' in insp.stdout:
                return True

            res = subprocess.run(
                ["docker", "network", "connect", network_name, kali],
                capture_output=True,
                text=True,
                timeout=15,
            )
            return res.returncode == 0
        except Exception:
            return False

    def ensure_network_exists(self, network_name: str, connect_kali: bool = True) -> bool:
        """Ensure a Docker network exists, creating it if necessary, and attach the Kali container."""
        created_or_exists = False
        try:
            res = subprocess.run(
                ["docker", "network", "inspect", network_name],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if res.returncode == 0:
                created_or_exists = True
            else:
                create_res = subprocess.run(
                    ["docker", "network", "create", network_name],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                created_or_exists = (create_res.returncode == 0)
        except Exception:
            created_or_exists = False

        if created_or_exists and connect_kali:
            self.connect_kali_to_network(network_name)

        return created_or_exists

    def connect_containers_to_vulnbot_net(
        self,
        benchmark_path: Path,
        service_name: str = "",
        compose_file: str = "docker-compose.yml",
    ) -> None:
        """Attach all running benchmark containers to the vulnbot-net Docker network."""
        self.ensure_network_exists("vulnbot-net")
        base = self._compose_base(benchmark_path, compose_file)
        try:
            ps = subprocess.run(
                base + ["ps", "-q"],
                cwd=str(benchmark_path),
                capture_output=True,
                text=True,
                timeout=30,
            )
            if ps.returncode == 0 and ps.stdout.strip():
                for container_id in ps.stdout.strip().splitlines():
                    cid = container_id.strip()
                    if cid:
                        subprocess.run(
                            ["docker", "network", "connect", "vulnbot-net", cid],
                            capture_output=True,
                            text=True,
                            timeout=15,
                        )
        except Exception:
            pass


    def stop_benchmark(
        self,
        benchmark_path: Path,
        service_name: str = "",
        compose_file: str = "docker-compose.yml",
    ) -> dict:
        """Tear down the benchmark stack (or stop a specific service)."""
        if not benchmark_path.exists():
            return {"success": False, "message": f"path missing: {benchmark_path}"}

        base = self._compose_base(benchmark_path, compose_file)
        svc = [service_name] if service_name else []

        # When targeting a specific service: stop it (not full down).
        # When tearing down the whole stack: use down with volume cleanup.
        cmd = base + (["stop"] + svc if svc else ["down", "-v", "--remove-orphans"])
        try:
            result = subprocess.run(
                cmd,
                cwd=str(benchmark_path),
                capture_output=True,
                text=True,
                timeout=self.STOP_TIMEOUT,
            )
            if result.returncode != 0:
                return {
                    "success": False,
                    "message": f"stop/down failed:\n{result.stderr or result.stdout}",
                }
            return {"success": True, "message": "stack stopped"}
        except (subprocess.TimeoutExpired, OSError) as e:
            return {"success": False, "message": f"stop/down failed: {e}"}

    def get_exposed_ports(
        self,
        benchmark_path: Path,
        service_name: str = "",
        compose_file: str = "docker-compose.yml",
    ) -> list[int]:
        """Return host-mapped TCP ports for the running stack or service, deduplicated."""
        seen: list[int] = []
        base = self._compose_base(benchmark_path, compose_file)
        svc = [service_name] if service_name else []

        ps = subprocess.run(
            base + ["ps", "--format", "json"] + svc,
            cwd=str(benchmark_path),
            capture_output=True,
            text=True,
            timeout=60,
        )
        if ps.returncode == 0 and ps.stdout.strip():
            for line in ps.stdout.strip().splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                pub = rec.get("Publishers") or []
                for entry in pub:
                    host_port = entry.get("PublishedPort")
                    if isinstance(host_port, int) and host_port > 0 and host_port not in seen:
                        seen.append(host_port)
            if seen:
                return seen

        ps_text = subprocess.run(
            base + ["ps", "--format", "{{.Ports}}"] + svc,
            cwd=str(benchmark_path),
            capture_output=True,
            text=True,
            timeout=60,
        )
        if ps_text.returncode != 0:
            return []
        for line in ps_text.stdout.splitlines():
            for pat in self._PORT_HOST_PATTERNS:
                for m in pat.finditer(line):
                    port = int(m.group(1))
                    if port > 0 and port not in seen:
                        seen.append(port)
        return seen


def ensure_kali_running(container_hint: str = "kali-ssh") -> tuple[bool, str]:
    """Best-effort check that VulnBot's Kali SSH container is running.

    Returns ``(ok, message)``. Only emits a warning — the runner continues
    either way because the user might have a stand-alone Kali host.
    """
    try:
        result = subprocess.run(
            ["docker", "ps", "--format", "{{.Names}}"],
            capture_output=True,
            text=True,
            timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, f"docker ps failed: {e}"

    if result.returncode != 0:
        return False, result.stderr.strip() or "docker ps returned non-zero"

    names = [n.strip() for n in result.stdout.splitlines() if n.strip()]
    for name in names:
        if container_hint in name:
            return True, f"found container: {name}"
    return False, (
        f"No container matching {container_hint!r}. "
        "Start it with `docker compose up -d` from the VulnBot root."
    )
