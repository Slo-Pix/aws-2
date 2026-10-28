# E3 findings — e3-use1-20261028

E3 demonstrates full Elastic Beanstalk content control through an authorized
test-owned dangling hostname. Success is unique attacker marker bytes served
through the original research hostname; name availability and CNAME
resolution alone are not counted.

- Attempted episodes: 15
- Valid episodes: 15
- Verified content control: 15
- Censored (no release in horizon): 0
- Aborted (setup/permission/health): 0
- Content-control rate: 1.000 (95% Wilson 0.796-1.000)

Scope: one region (us-east-1), two accounts. This does not establish
all-account/all-region behavior, a deployed EB defender (E2), live policy
superiority (E4), or containment (E7). It supports the B2 full-content claim.
