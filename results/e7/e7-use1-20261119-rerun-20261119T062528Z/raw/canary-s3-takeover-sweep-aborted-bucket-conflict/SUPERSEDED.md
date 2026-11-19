`CreateBucket` failed with `OperationAborted: A conflicting conditional
operation is currently in progress against this resource.` about 23 minutes
after this trial's own cleanup released and deleted the same bucket name
(`e7-canary-s3-takeover-event...`), from the preceding
`*-notifyonly-validation` run. This is S3's transient internal name-state
lock settling, not a code defect or ownership ambiguity -- but the driver had
no retry for it. Fixed in `e7_live.py`'s `E7S3Driver.owner_provision` (bounded
retry with backoff on `OperationAborted` only; `BucketAlreadyExists` /
`BucketAlreadyOwnedByYou`, the actual ownership signals, are untouched and
still raise/resolve immediately). Preserved here, not deleted, as the explicit
evidence for that fix. The trial was re-run as `canary-s3-takeover-event`
(unsuffixed) after the fix.
