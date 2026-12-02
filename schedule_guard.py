from datetime import datetime, timezone
import json
import os
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from zoneinfo import ZoneInfo


BACKUP_RUN_TITLE = "NodeSeek 15:00 补跑检查"
BEIJING = ZoneInfo("Asia/Shanghai")


def should_run_backup(now):
    beijing_now = now.astimezone(BEIJING)
    if beijing_now.hour < 15:
        print("Skip backup: it is before 15:00 Beijing time.")
        return False

    midnight = beijing_now.replace(hour=0, minute=0, second=0, microsecond=0)
    midnight_utc = midnight.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    query = urlencode({
        "branch": os.environ["GITHUB_REF_NAME"],
        "event": "schedule",
        "created": f">={midnight_utc}",
        "per_page": 100,
    })
    api = os.environ["GITHUB_API_URL"]
    repo = os.environ["GITHUB_REPOSITORY"]
    request = Request(
        f"{api}/repos/{repo}/actions/workflows/daily.yml/runs?{query}",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
        },
    )
    with urlopen(request, timeout=30) as response:
        history = json.load(response)

    runs = history["workflow_runs"]
    if len(runs) != history["total_count"]:
        raise RuntimeError("GitHub returned incomplete scheduled run history.")
    run_id = os.environ["GITHUB_RUN_ID"]
    if not any(str(run["id"]) == run_id for run in runs):
        raise RuntimeError("The current backup run is missing from today's scheduled run history.")

    for run in runs:
        if str(run["id"]) != run_id and run["display_title"] != BACKUP_RUN_TITLE:
            print(f"Skip backup: today's primary schedule already has run {run['id']}.")
            return False

    print("Run backup: no primary scheduled run was recorded today.")
    return True


def main():
    result = should_run_backup(datetime.now(timezone.utc))
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"should_run={str(result).lower()}\n")


if __name__ == "__main__":
    main()
