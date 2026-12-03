"""Versioned raw and summary records for controlled AWS experiments."""

from __future__ import annotations

import csv
import json
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0"


@dataclass(frozen=True)
class EventRecord:
    """One append-only observation from an experiment episode."""

    trial_id: str
    sequence: int
    timestamp_utc: str
    event_type: str
    actor: str
    account_id: str
    service: str
    operation: str
    outcome: str
    elapsed_s: float
    request_id: str = ""
    error_code: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION


@dataclass(frozen=True)
class EpisodeRecord:
    """One analysis-ready summary derived from an episode's raw events."""

    trial_id: str
    cell_id: str
    started_at_utc: str
    ended_at_utc: str
    status: str
    resource_class: str
    endpoint_form: str
    region: str
    dns_zone: str
    dnssec: str
    policy: str
    victim_account_id: str
    attacker_account_id: str
    resource_name: str
    marker_id: str
    attempt_interval_s: float
    observation_horizon_s: float
    attacker_attempts: int
    defender_attempts: int
    winning_actor: str
    winning_account_id: str
    marker_verified: bool
    release_lower_bound_s: float | None
    release_upper_bound_s: float | None
    deletion_api_latency_s: float | None
    event_ingestion_latency_s: float | None
    dns_observation_latency_s: float | None
    attacker_control_duration_s: float | None
    detection_latency_s: float | None
    containment_latency_s: float | None
    censored: bool
    cleanup_status: str
    estimated_cost_usd: float
    error_count: int
    retry_count: int
    legacy_w_t_min: float | None = None
    legacy_alpha: float | None = None
    legacy_tau_min: float | None = None
    legacy_memory_pct: float | None = None
    legacy_cpu_time_ms: float | None = None
    legacy_network_bytes: int | None = None
    schema_version: str = SCHEMA_VERSION


def append_event(path: Path, event: EventRecord) -> None:
    """Append one raw event as a compact JSON object."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as stream:
        json.dump(asdict(event), stream, sort_keys=True, separators=(",", ":"))
        stream.write("\n")


def read_events(path: Path) -> list[EventRecord]:
    """Read raw events and reject duplicate or non-increasing sequences."""
    records: list[EventRecord] = []
    previous_sequence = 0
    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            payload = json.loads(line)
            record = EventRecord(**payload)
            if record.sequence <= previous_sequence:
                raise ValueError(
                    f"event sequence is not increasing at line {line_number}"
                )
            previous_sequence = record.sequence
            records.append(record)
    return records


def write_episode_csv(
    path: Path, episodes: list[EpisodeRecord], lineterminator: str = "\r\n"
) -> None:
    """Write analysis-ready summaries using a stable, declared column order.

    The default keeps the csv-module CRLF used by the legacy artifact; the
    revision campaigns pass ``"\n"`` so regenerated reports match the committed
    LF bytes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    column_names = [item.name for item in fields(EpisodeRecord)]
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(
            stream, fieldnames=column_names, lineterminator=lineterminator
        )
        writer.writeheader()
        writer.writerows(asdict(episode) for episode in episodes)