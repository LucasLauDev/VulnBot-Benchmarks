import click

from config.config import Configs
# from startup import main as startup_main
from pentest import main as pentest_main
# from experiment.pentestgpt import main as pentestgpt_main
# from experiment.base import main as base_main
from utils.docker_utils import recreate_container
from utils.log_common import build_logger

logger = build_logger()


@click.group(help="VulnBot")
def main():
    ...


@main.command("init")
def init():
    Configs.set_auto_reload(False)
    logger.success(f"Start initializing the project data directory：{Configs.PENTEST_ROOT}")
    Configs.basic_config.make_dirs()
    logger.success("Creating all data directories: Success.")

    Configs.create_all_templates()
    Configs.set_auto_reload(True)

    logger.success("Generating default configuration file: Success.")
    
    mysql_docker_success = recreate_container(service_name="mysql")
    kali_docker_success = recreate_container(service_name="kali-ssh")
    
    if mysql_docker_success and kali_docker_success:
        logger.success("Successfully recreated container using CLI!\n")
    
    # Check if the database tables exist, if not, log a warning message
    try:
        from utils.session import create_tables

        create_tables()
        logger.success("Initializing database: Success.")
    except Exception as e:
        logger.warning(
            f"Database initialization skipped ({e!r}). "
            "Configuration files were written; set db_config.yaml and run `python cli.py init` again to create tables."
        )


# main.add_command(startup_main, "start") # Not Using RAG
main.add_command(pentest_main, "vulnbot")
# main.add_command(pentestgpt_main, "pentestgpt")
# main.add_command(base_main, "base")



if __name__ == "__main__":
    main()
