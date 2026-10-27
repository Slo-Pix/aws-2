"""Use browser-login temporary credentials in memory for the installed provider."""

import json
import os
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def main() -> None:
    result = subprocess.run(
        ["aws", "configure", "export-credentials", "--profile", "e2-admin",
         "--region", "us-east-1", "--format", "process"],
        capture_output=True, text=True,
    )
    if result.returncode:
        raise RuntimeError(f"Unable to obtain e2-admin credentials: {result.stderr.strip()}")
    credentials = json.loads(result.stdout)
    environment = os.environ.copy()
    environment.update({
        "AWS_ACCESS_KEY_ID": credentials["AccessKeyId"],
        "AWS_SECRET_ACCESS_KEY": credentials["SecretAccessKey"],
        "AWS_SESSION_TOKEN": credentials["SessionToken"],
        "AWS_REGION": "us-east-1", "AWS_DEFAULT_REGION": "us-east-1",
        "AWS_EC2_METADATA_DISABLED": "true", "AWS_PAGER": "",
    })
    environment.pop("AWS_PROFILE", None)
    environment.pop("AWS_DEFAULT_PROFILE", None)
    raise SystemExit(subprocess.run(
        ["terraform", f"-chdir={ROOT / 'deployment'}", *sys.argv[1:]], env=environment,
    ).returncode)


if __name__ == "__main__":
    main()
