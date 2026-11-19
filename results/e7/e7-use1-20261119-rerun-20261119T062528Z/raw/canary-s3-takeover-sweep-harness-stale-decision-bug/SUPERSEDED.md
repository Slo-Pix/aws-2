`wait_for_decision` in `e7_pilot.py` had a real bug: it treated *any*
DynamoDB decision item whose `sk` starts with this hostname as proof that a
decision had been reached for *this* trial's own activation, picking
`max(matches, key=lambda d: d["finished_at"])` among whatever existed at the
moment of the first poll. Because this canary hostname was reused across
earlier attempts (the `-notifyonly-validation` and `-aborted-bucket-conflict*`
runs), a stale decision item from one of those earlier runs was already
present in the table. The harness's very first poll (immediately after this
trial's own activation) found only that stale item -- the real new decision
had not been written yet -- and returned it immediately as if it were this
trial's result, without ever re-polling for the genuinely new one.

Confirmed directly against DynamoDB (`team-e7-state`, `pk=decision#e7`): a
correct, fresh decision *was* written by the containment Lambda for this
activation (`action: delete_record`, `classification: external_confirmed`,
`policy: delete_record`), a few seconds after the stale one the harness
reported. The Lambda/containment logic was correct throughout; only the
harness's own result-polling was defective.

Fixed in `e7_pilot.wait_for_decision` by adding a `not_before_utc` cutoff
(this trial's own `activation_utc`, from the same clock the Lambda stamps
`finished_at` with) so a decision item is only accepted if it was actually
finished at or after this trial's own activation. Covered by a new test,
`test_stale_decision_from_a_reused_hostname_is_never_picked_up`. Preserved
here, not deleted, as the evidence for that fix. Re-run as
`canary-s3-takeover-event`/`-sweep` (unsuffixed) after the fix.
