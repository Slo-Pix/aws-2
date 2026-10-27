"""Exposure-window simulator for AWS subdomain-takeover timing.

A small, dependency-free (standard-library only) model of the race between
an attacker reclaiming a dangling cloud resource name and a defender's
event-driven remediation framework. Used to:

  * reproduce the thesis V-shape (attacker success ratio vs. wait time), and
  * extend it with attacker polling rate and an adaptive wait-time policy.

The deallocation-delay parameters are illustrative values calibrated to the
thesis results, NOT measured ground truth. Measuring the real distribution on
AWS is the planned empirical contribution of the revised paper.
"""

__all__ = ["model", "experiment"]
__version__ = "0.0.1"
