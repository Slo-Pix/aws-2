"""Correct the acquisition stage in trials.csv from each trial's own workflow history.

Problem (found 2026-12-03): run_e6.py took ``create_accepted_utc`` from Lambda log
lines. The Lambda function served concurrent invocations, so for 8 of the 18
confirmatory EB trials (eb-006, 007, 009, 010, 013, 014, 015, 017) the matched log
line belonged to a different, concurrent invocation. Those trials show acquisition
4.8-24.8 s after deletion, although every EB trial needed two Reclaim attempts
240 s apart.

Fix: acquisition is the completion (``TaskSucceeded``) of the last successful
``Reclaim`` task in the trial's own ``raw/<trial>/sfn-history.json``. This is an
upper bound on the moment the creation was accepted, and it is attributable to
exactly one trial. It is applied to every trial (S3 and EB, canaries included) so
that one definition holds throughout; S3 values move by at most 0.05 s.

Columns rewritten: deletion_to_acquisition_s, first_action_to_accepted_s,
accepted_to_verified_ready_s. Raw evidence under raw/ is not modified. The
uncorrected file is kept as trials.pre-correction.csv.

    python results/e6/e6-use1-20261028/correct_acquisition.py
    python results/e6/e6-use1-20261028/analyze.py
"""

from __future__ import annotations

import csv
import json
import shutil
from datetime import datetime
from pathlib import Path

CAMPDIR = Path(__file__).resolve().parent
TRIALS = CAMPDIR / "trials.csv"
BACKUP = CAMPDIR / "trials.pre-correction.csv"
NOTE = "acquisition from own SFN history (correct_acquisition.py)"


def last_reclaim_success(history: list[dict]) -> float | None:
    state = None
    last = None
    for ev in history:
        if ev.get("type") == "TaskStateEntered":
            state = (ev.get("stateEnteredEventDetails") or {}).get("name")
        elif ev.get("type") == "TaskSucceeded" and state == "Reclaim":
            last = ev.get("timestamp")
    if last is None:
        return None
    return datetime.fromisoformat(str(last)).timestamp()


def main() -> None:
    if not BACKUP.exists():
        shutil.copyfile(TRIALS, BACKUP)
    with BACKUP.open(encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        fields = reader.fieldnames
        rows = list(reader)

    changed = []
    for row in rows:
        raw = CAMPDIR / "raw" / row["trial_id"]
        hist_path = raw / "sfn-history.json"
        if not hist_path.exists():
            continue
        history = json.loads(hist_path.read_text(encoding="utf-8"))
        acq = last_reclaim_success(history)
        if acq is None:
            continue
        stages = json.loads((raw / "result.json").read_text(encoding="utf-8"))["stages_utc"]
        t0 = stages["delete_request_start_utc"]
        first = stages.get("first_reclaim_task_started_utc")
        ready = stages.get("verified_ready_utc")

        old = row["deletion_to_acquisition_s"]
        row["deletion_to_acquisition_s"] = repr(acq - t0)
        row["first_action_to_accepted_s"] = repr(acq - first) if first else ""
        row["accepted_to_verified_ready_s"] = repr(ready - acq) if ready else ""
        notes = row.get("notes") or ""
        if NOTE not in notes:
            row["notes"] = (notes + "; " if notes else "") + NOTE
        if old and abs(float(old) - (acq - t0)) > 1.0:
            changed.append((row["trial_id"], float(old), acq - t0))

    with TRIALS.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    for tid, old, new in changed:
        print(f"{tid}: {old:.2f} s -> {new:.2f} s")


if __name__ == "__main__":
    main()
