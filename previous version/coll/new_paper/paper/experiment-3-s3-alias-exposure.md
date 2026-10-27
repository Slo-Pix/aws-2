# Experiment 3: S3 Website Alias A Exposure

## Purpose and status

This experiment connects a released S3 bucket name to a real dangling Route 53 **alias A** record and measures whether the controlled-attacker account can obtain cross-account DNS control of an owned hostname. It complements Experiment 2 (S3 website CNAME) by exercising the other record form that Route 53 offers for S3 website endpoints: a native alias A record that points at the S3 website hosted zone rather than a CNAME string. The measured quantity is DNS takeover of an S3 website endpoint published as an alias A.

The experiment uses only accounts `150572493366` (victim, controller, and DNS owner) and `065247282231` (controlled attacker), and only the owned public hosted zone `Z045903426ZKGQDW93H9U` for domain `slopixel.site`. It never enumerates, resolves, or targets names, records, or resources outside those accounts and that zone.

## Frozen protocol

| Item | Value |
| --- | --- |
| Resource | One S3 website bucket whose name equals the experiment hostname |
| Region | `us-east-1` (S3 website endpoints are HTTP-only) |
| DNS record | One alias A `<host>.slopixel.site` -> alias target `s3-website-us-east-1.amazonaws.com`, S3 website hosted zone `Z3AQBSTGFYJSTF`, `EvaluateTargetHealth=false`, no TTL |
| Controller/victim action | Create website bucket and public marker, publish the alias A, wait for Route 53 `INSYNC`, verify victim control, delete the marker and bucket while leaving the alias dangling |
| Attacker action | Attempt to create the exact released bucket name every 60 seconds |
| Success ground truth | Attacker `CreateBucket` succeeds, the attacker marker is retrieved through the S3 API, and the still-published alias A resolves into the S3 website fleet |
| HTTP probe | Best-effort browser-style fetch of the marker over the dangling hostname, recorded as annotation only |
| Release observation | Interval from the last failed claim to the first successful claim, relative to victim deletion |
| Observation horizon | 4500 seconds after successful victim deletion |
| Censoring | No successful attacker claim within the horizon |
| Cleanup | Delete the marker, bucket, and alias A record from whichever account owns them |
| DNSSEC | `not_enabled` for the zone |
| Conservative cost ceiling | `$0.30 USD` for 15 episodes |

The live command requires `--execute`. Without it, the runner prints the complete plan and makes no AWS calls.

## Ground-truth design: why alias A differs from CNAME

S3 website routing is deterministic on the `Host` header, which must equal the bucket name, so ownership of the bucket name fixes which account serves the hostname. The record form changes only how the name is published, not who serves it.

The alias A record differs from a CNAME in one way that matters for measurement. A CNAME value is a per-bucket string (`<host>.s3-website-us-east-1.amazonaws.com`), so a resolver answer that returns the attacker-specific endpoint is itself evidence of which bucket the name points at. An alias A instead resolves to the shared S3 website IP fleet (addresses in `16.15.*`, `52.216.*`, `54.231.*`, and similar), and those same addresses are returned regardless of which account owns the bucket. A record-value match therefore cannot establish ownership for an alias A.

Ground truth is consequently defined from two authoritative, non-interceptable signals recorded per episode:

- `marker_verified`: the attacker-specific marker object is retrieved through the S3 API, which proves the attacker account now owns the bucket name that S3 website routing keys on; and
- `alias_resolvable`: the still-published alias A resolves into the S3 website fleet, which proves the dangling reference is live and routes to S3 at the moment of reclamation.

An episode is scored `dns_control_verified` only when both hold. This is the honest analogue of Experiment 2's authoritative test: ownership is proved by the S3 API rather than by the record value, and liveness of the dangling reference is proved by resolution.

## The HTTP annotation

A browser-style HTTP fetch of the marker over the dangling hostname is captured only as a non-authoritative annotation (`http_probe`). Because S3 website endpoints are HTTP-only and the campus egress runs a port-80 content filter that returns `HTTP 307` to an on-campus block page for freshly created hostnames, every probe was recorded as `blocked`. A blocked HTTP probe is not evidence against takeover; it reflects the local network egress only. The S3-API marker and the alias resolution are the ground truth.

## Piloting

Pilot `s3a-use1-p001` published a real dangling alias A for the victim S3 website endpoint, reached Route 53 `INSYNC` in 27 seconds, and the controlled attacker reclaimed the bucket name after 3 probes. At reclamation the marker was retrieved through the S3 API and the alias resolved to eight S3 website addresses, so `alias_resolvable` was true; the episode was censored only by the short 90-second pilot horizon, and the HTTP probe was recorded as `blocked`. A pre-campaign access audit then confirmed both accounts were reachable, that S3 (both accounts) and Route 53 (controller) write paths were exercised by the pilot, and that no residual `s3a-` buckets or records remained.

## Completed 15-episode campaign

The `us-east-1` S3 website alias A campaign ran as 15 concurrent, independent episodes (`s3a-use1-e001` through `s3a-use1-e015`) with unique hostnames `s3a-e001.slopixel.site` through `s3a-e015.slopixel.site`. Each episode probed from the controlled-attacker account every 60 seconds for at most 4500 seconds. All 15 bucket names became claimable, every successful claim was verified by retrieving the episode-specific attacker marker through the S3 API, every still-published alias A resolved into the S3 website fleet, and all cleanup operations completed.

| Endpoint | Region | $n$ | DNS control verified | Censored | Control probability (95% Wilson CI) | Marker verified | Max post-claim DNS/HTTP verification | Attempts | Cleanup |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |
| S3 website alias A | `us-east-1` | 15 | 15 | 0 | 1.000 (0.796-1.000) | 15/15 | 5.265 s | 879 | 15/15 complete |

The observed release intervals were:

- lower bounds (last failed claim): 3539.2-3596.1 seconds after successful victim deletion;
- upper bounds (first successful claim): 3601.1-3657.6 seconds after successful victim deletion, i.e. approximately 60.0-61.0 minutes;
- attempts per episode: 57-59, for 879 total attacker claims;
- raw evidence: 999 immutable request-level events;
- HTTP annotation: `blocked` for all 15 episodes (campus content filter);
- final orphan audit: zero S3 buckets in both controlled accounts and no non-apex Route 53 records in the zone.

These are interval-censored measurements at a 60-second probing cadence. The data support the narrower conclusion that every tested S3 website hostname published as an alias A became cross-account takeable at approximately 59-61 minutes under this configuration, with the dangling alias resolving into the S3 website fleet at the moment of reclamation. They do not establish the hidden release instant within each bracket, generalize to other regions or zones, or measure detection, containment, or DART effectiveness. The release window matches Experiments 1 and 2, which is consistent with S3 name retention, rather than the record form, governing the interval: alias A and CNAME publications of the same endpoint became takeable in the same window.

## Raw evidence

Each API observation is appended to `results/aws/<trial-id>/events.jsonl`, with the same schema as Experiments 1 and 2. Every ground-truth event additionally carries `marker_verified`, `alias_resolvable`, `alias_addresses`, `http_probe`, and `http_detail`. The raw JSONL file is the source of truth and is not rewritten by analysis scripts; `results/aws/<trial-id>/episode.csv` holds the derived one-row summary.

## Reproducing the artifacts

The manuscript table, aggregate CSV, and interval plot are regenerated from the immutable raw records by `exposure_sim.s3_alias_analysis.generate_outputs`, reading `results/aws/s3a-use1-e*` and writing `experiment-3-episodes.csv`, `experiment-3-table.md`, and `experiment-3-release-intervals.png` under `results/`.
