import subprocess
import sys

from utils.log_common import build_logger

logger = build_logger()

def recreate_container(
    compose_file: str = "docker/docker-compose.yml", service_name: str = "mysql"
) -> bool:
    """Recreates Docker container(s) while streaming real-time progress to stdout."""
    cmd = ["docker", "compose", "-f", compose_file, "up", "-d", "--force-recreate", "--wait"]

    if service_name:
        cmd.append(service_name)

    logger.success(f"🚀 Starting process for service: '{service_name or 'all'}'...")
    logger.success(f"Executing: {' '.join(cmd)}\n")

    try:
        # Use Popen to stream stdout and stderr live in real-time
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )

        # Print each output line as Docker Compose processes/installs
        if process.stdout:
            for line in iter(process.stdout.readline, ""):
                logger.success(line, end="", flush=True)

        process.wait()

        if process.returncode == 0:
            logger.success(
                f"✅ Finished install and start up for '{service_name or 'all'}'!"
            )
            return True
        else:
            logger.error(
                f"❌ Process failed with return code {process.returncode}",
                file=sys.stderr,
            )
            return False

    except Exception as e:
        logger.error(f"❌ Unexpected error occurred: {e}", file=sys.stderr)
        return False