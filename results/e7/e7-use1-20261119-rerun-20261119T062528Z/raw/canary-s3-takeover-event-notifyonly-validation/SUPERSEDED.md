# Superseded canary note

`canary-s3-takeover-event-notifyonly-validation` and
`canary-s3-takeover-sweep-notifyonly-validation` were the **first** run of the
S3 takeover canaries. The controller stack had just been (re)deployed with
`E7_POLICY=notify_only` (the conservative default), before the operator
approved switching it to the frozen protocol's `delete_record` policy. They
are preserved, not deleted, because they are valid and informative evidence in
their own right:

- `classification: external_confirmed` with
  `basis: "head-bucket 403 plus a CreateBucket probe returning
  BucketAlreadyExists"` -- the corrected S3 ownership probe worked correctly
  live, at zero mutation risk, before any DNS mutation was authorized.
- `action: notify`, `status: not_contained` -- expected and correct under
  `notify_only`; this is **not** a failure of the containment logic, it is the
  conservative default behaving exactly as designed.

They are excluded from the campaign's reportable statistics (their
`trial_id` was rewritten to the `-notifyonly-validation` suffix so they do not
collide with the real, policy-corrected canaries of the same cell, which were
re-run immediately after redeploying the controller stack with
`E7_POLICY=delete_record`). See `campaign.log` for the redeploy timestamp.
