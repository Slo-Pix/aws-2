# SUPERSEDED: canary-ns attempt 1

Passed its acceptance conditions (status rejected_control_validated, primary-mode code InvalidBucketNamespace in all 10 rounds, both controls and the owner recreation succeeded, cleanup complete) under the ORIGINAL configuration/code fingerprints.
Superseded, not failed: the website poll horizon (120 s -> 900 s) and the observation-capture code changed after canary-web attempt 1 failed, so the config and code fingerprints changed and this canary can no longer gate. Preserved unmodified; the gate is re-run under the final configuration (attempt 2).
