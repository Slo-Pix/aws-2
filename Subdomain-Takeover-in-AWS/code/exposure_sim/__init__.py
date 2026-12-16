"""Measurement harness, analysis, and timing model for AWS deallocation delay.

Three kinds of module live here:

  * ``*_pilot.py`` / ``*_campaign.py`` -- the controlled two-account harness that
    produced the raw records under ``results/aws/``. These call AWS.
  * ``*_analysis.py``, ``latency_analysis``, ``matcher_analysis`` -- offline
    analysis that regenerates the reported tables and figures from those records.
  * ``model.py``, ``dart.py``, ``experiment.py``, ``measured_dart.py`` -- the
    attacker-versus-defender timing model. ``measured_dart`` parameterizes it
    with the measured deallocation delays and produces the policy comparison.

Only the pilot and campaign modules touch the network. Everything else is local
and deterministic given a seed.
"""

__version__ = "0.0.1"
__version__ = "0.0.1"
