# Experiment 2: S3 Website CNAME Exposure

## Purpose and status

This experiment connects a released S3 bucket name to a real dangling CNAME and measures whether the controlled-attacker account can obtain cross-account DNS control of an owned hostname. It extends the resource-only release of Experiment 1 by adding a live Route 53 record, so the measured quantity is DNS takeover of an S3 website endpoint rather than bare bucket-name reclamation.

The experiment uses only accounts `150572493366` (victim, controller, and DNS owner) and `065247282231` (controlled attacker), and only the owned public hosted zone `Z045903426ZKGQDW93H9U` for domain `slopixel.site`. It never enumerates, resolves, or targets names, records, or resources outside those accounts and that zone.

## Frozen protocol

| Item | Value |
| --- | --- |
| Resource | One S3 website bucket whose name equals the experiment hostname |
| Region | `us-east-1` (S3 website endpoints are HTTP-only) |
| DNS record | One CNAME `<host>.slopixel.site` -> `<host>.s3-website-us-east-1.amazonaws.com` in zone `Z045903426ZKGQDW93H9U` |
| Controller/victim action | Create website bucket and public marker, publish the CNAME, wait for Route 53 `INSYNC`, verify victim control, delete the marker and bucket while leaving the CNAME dangling |
| Attacker action | Attempt to create the exact released bucket name every 60 seconds |
| Success ground truth | Attacker `CreateBucket` succeeds, the attacker marker is retrieved through the S3 API, and the still-published CNAME resolves to the attacker-owned website endpoint |
| HTTP probe | Best-effort browser-style fetch of the marker over the dangling hostname, recorded as annotation only |
| Release observation | Interval from the last failed claim to the first successful claim, relative to victim deletion |
| Observation horizon | 4500 seconds after successful victim deletion |
| Censoring | No successful attacker claim within the horizon |
| Cleanup | Delete the marker, bucket, and CNAME from whichever account owns them |
| DNSSEC | `not_enabled` for the zone |
| Conservative cost ceiling | `$0.30 USD` for 15 episodes |

The live command requires `--execute`. Without it, the runner prints the complete plan and makes no AWS calls.

## Ground-truth design and the HTTP annotation

S3 website routing is deterministic on the `Host` header, which must equal the bucket name. Ownership of the bucket name therefore fixes which account serves the hostname. The experiment establishes takeover from two authoritative, non-interceptable signals: retrieval of the attacker-specific marker through the S3 API, and resolution of the still-published CNAME to the attacker-owned website endpoint. Both are recorded per episode as `marker_verified` and `cname_points_to_attacker_endpoint`.

A browser-style HTTP fetch of the marker over the dangling hostname is captured only as a non-authoritative annotation (`http_probe`). During piloting, every port-80 fetch of a freshly created experiment hostname returned `HTTP 307` to an on-campus content-filter block page (`http://192.168.2.6:8090/v1/ips/block/webcat?...`). Because S3 website endpoints are HTTP-only, HTTPS cannot bypass the filter. The HTTP path was therefore demoted to annotation and the S3-API/DNS signals are the ground truth. A blocked HTTP probe is not evidence against takeover; it reflects the local network egress only.

## Piloting and preserved negative evidence

Two aborted 15-episode batches are preserved as immutable evidence of harness failure modes, not of provider behavior:

- `s3c-use1-e001`-`e015`: all aborted with `NXDOMAIN` because verification queried DNS before Route 53 had propagated. Fixed by polling `GetChange` to `INSYNC` before any resolution.
- `s3c-use1-r1-e001`-`e015`: all aborted with an HTTP `urlopen` timeout because 15 concurrent `getaddrinfo` lookups through the local resolver exceeded the timeout. Fixed by resolving the endpoint with `dnspython` and connecting by IP with an explicit `Host` header.

Pilot `s3c-use1-p003` then published a real dangling CNAME, the controlled attacker reclaimed the bucket name after 3 probes, and the dangling CNAME resolved to the attacker endpoint; the episode was censored only by the short pilot horizon, and the HTTP probe was recorded as `blocked`.

## Completed 15-episode campaign

The `us-east-1` S3 website CNAME campaign ran as 15 concurrent, independent episodes (`s3c-use1-r2-e001` through `s3c-use1-r2-e015`) with unique hostnames `s3c-r2-e001.slopixel.site` through `s3c-r2-e015.slopixel.site`. Each episode probed from the controlled-attacker account every 60 seconds for at most 4500 seconds. All 15 bucket names became claimable, every successful claim was verified by retrieving the episode-specific attacker marker through the S3 API, every still-published CNAME resolved to the attacker-owned website endpoint, and all cleanup operations completed.

| Endpoint | Region | $n$ | DNS control verified | Censored | Control probability (95% Wilson CI) | Marker verified | Max post-claim DNS/HTTP verification | Attempts | Cleanup |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |
| S3 website CNAME | `us-east-1` | 15 | 15 | 0 | 1.000 (0.796-1.000) | 15/15 | 0.141 s | 900 | 15/15 complete |

The observed release intervals were:

- lower bounds (last failed claim): 3553.1-3557.5 seconds after successful victim deletion;
- upper bounds (first successful claim): 3614.2-3618.5 seconds after successful victim deletion, i.e. approximately 59.2-60.3 minutes;
- attempts per episode: 60, for 900 total attacker claims;
- raw evidence: 1020 immutable request-level events;
- HTTP annotation: `blocked` for all 15 episodes (campus content filter);
- final orphan audit: zero S3 buckets in both controlled accounts and no non-apex Route 53 records in the zone.

These are interval-censored measurements at a 60-second probing cadence. The data support the narrower conclusion that every tested S3 website hostname became cross-account takeable at approximately 59-61 minutes under this configuration, with the dangling CNAME transferring to the attacker endpoint at the moment of reclamation. They do not establish the hidden release instant within each bracket, generalize to other regions or zones, or measure detection, containment, or DART effectiveness. The release window matches Experiment 1's resource-only bracket, which is consistent with S3 name retention, rather than DNS propagation, governing the interval.

## Raw evidence

Each API observation is appended to `results/aws/<trial-id>/events.jsonl`, with the same schema as Experiment 1. Every ground-truth event additionally carries `marker_verified`, `cname_points_to_attacker_endpoint`, `http_probe`, and `http_detail`. The raw JSONL file is the source of truth and is not rewritten by analysis scripts; `results/aws/<trial-id>/episode.csv` holds the derived one-row summary.

## Reproducing the artifacts

The manuscript table, aggregate CSV, and interval plot are regenerated from the immutable raw records by `exposure_sim.s3_cname_analysis.generate_outputs`, reading `results/aws/s3c-use1-r2-e*` and writing `experiment-2-episodes.csv`, `experiment-2-table.md`, and `experiment-2-release-intervals.png` under `results/`.
