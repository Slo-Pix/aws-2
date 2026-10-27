"""Tests for the event-latency decomposition analysis. Offline, deterministic."""

from __future__ import annotations

import csv
from pathlib import Path

from exposure_sim import latency_analysis as la


def _write_episode(directory: Path, trial: str, **fields: object) -> None:
    path = directory / "aws" / trial / "episode.csv"
    path.parent.mkdir(parents=True, exist_ok=True)
    columns = [
        "resource_class", "deletion_api_latency_s", "event_ingestion_latency_s",
        "detection_latency_s", "dns_observation_latency_s", "containment_latency_s",
        "release_lower_bound_s", "release_upper_bound_s",
    ]
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        writer.writerow({key: fields.get(key, "") for key in columns})


def _seed(tmp_path: Path) -> None:
    _write_episode(tmp_path, "s3-1", resource_class="s3_website",
                   deletion_api_latency_s=0.5, dns_observation_latency_s=0.1,
                   release_lower_bound_s=3540, release_upper_bound_s=3600)
    _write_episode(tmp_path, "s3-2", resource_class="s3_website",
                   deletion_api_latency_s=0.7, dns_observation_latency_s=0.3,
                   release_lower_bound_s=3550, release_upper_bound_s=3610)
    _write_episode(tmp_path, "dart-1", resource_class="s3_bucket",
                   containment_latency_s=0.0005,
                   release_lower_bound_s="", release_upper_bound_s="")


def test_measured_stages_summarized(tmp_path: Path) -> None:
    _seed(tmp_path)
    summaries = {s.field: s for s in la.build_summary(results_dir=tmp_path)}
    assert summaries["deletion_api_latency_s"].n == 2
    assert 0.59 < summaries["deletion_api_latency_s"].mean_s < 0.61
    assert summaries["containment_latency_s"].n == 1


def test_undeployed_stages_have_zero_samples(tmp_path: Path) -> None:
    _seed(tmp_path)
    summaries = {s.field: s for s in la.build_summary(results_dir=tmp_path)}
    assert summaries["event_ingestion_latency_s"].n == 0
    assert summaries["event_ingestion_latency_s"].measured is False
    assert summaries["detection_latency_s"].measured is True
    assert summaries["detection_latency_s"].n == 0


def test_release_delay_grouped_by_class(tmp_path: Path) -> None:
    _seed(tmp_path)
    grouped = la._release_delay_by_class(la._episode_rows(tmp_path))
    assert "s3_website" in grouped
    assert len(grouped["s3_website"]) == 2  # the dart-1 episode is censored (no bracket)


def test_generate_outputs_writes_artifacts(tmp_path: Path) -> None:
    _seed(tmp_path)
    la.generate_outputs(results_dir=tmp_path)
    table = (tmp_path / "latency-decomposition-table.md").read_text(encoding="utf-8")
    assert "Deletion API call" in table
    assert "not separately isolated" in table  # ingestion row is honest
    assert (tmp_path / "latency-decomposition.csv").exists()


if __name__ == "__main__":
    import sys
    import tempfile

    tests = sorted(
        (name, obj)
        for name, obj in list(globals().items())
        if name.startswith("test_") and callable(obj)
    )
    failures = 0
    for name, fn in tests:
        try:
            with tempfile.TemporaryDirectory() as directory:
                fn(Path(directory))
            print(f"PASS  {name}")
        except AssertionError as exc:
            failures += 1
            print(f"FAIL  {name}: {exc}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    sys.exit(1 if failures else 0)
