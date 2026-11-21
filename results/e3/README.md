# E3: Full EB content takeover

Status: **complete** in us-east-1 (campaign `e3-use1-20261028`): 15/15 trials
ended in verified attacker content control through the test hostname (95% Wilson
79.6%-100%; 0 censored, 0 aborted). Cross-account release brackets: 123.1-206.3 s
after termination. Source of truth:
[findings](e3-use1-20261028/findings.md), [trials.csv](e3-use1-20261028/trials.csv).
See [the proposal](../../proposal.md) for the design.
Setup and execution requirements: [teammate E3/E4 handoff](TEAMMATE-HANDOFF.md).
For the teammate using their own two accounts, use the focused
[E3-only from-scratch agent handoff](E3-AGENT-HANDOFF.md).
Covers B2 and RQ1. Use only authorized test names and accounts. Retain scoped
permissions, raw deployment records, marker verification through the test
hostname, failures, and cleanup. Name availability alone is not content takeover.
