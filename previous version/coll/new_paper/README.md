----------------------------
NEW PAPER - WORKING REPO
----------------------------

[+] Revision of the twice-rejected paper "Examining the Subdomain Takeover Vulnerability in AWS due to Dangling Resources" (rejected at AsiaCCS 2026 Cycle 2 and ACM TWEB; TWEB is final / no resubmission). Targeting a new, better-matched venue.
[+] The consolidated review catalog, revision plan, legacy experiment summary, and completion criteria are in [../README.md](../README.md). Experiment prerequisites are in [../todo.md](../todo.md).
[+] Working title direction: foreground measurement + adaptive remediation timing, not "examining".

----------------------------
THE NOVELTY REFRAME (WHY THIS REPO EXISTS)
----------------------------

[+] A majority of the reviewer set framed the contribution as orchestration or a tools paper: 28B, TWEB R2, and TWEB R3 did so explicitly, while TWEB R1 was mixed and also called the event-driven approach novel. AsiaCCS 28A and 28C did not make this criticism.
[+] The fix is not more engineering. It is to turn the timing observation into the contribution:
    [+] Measure the cloud resource-deallocation exposure window (the delay D between deletion and when the name becomes reclaimable) across resource types, workloads, and providers.
    [+] Derive a provider-agnostic, adaptive wait-time policy from that distribution, replacing the hand-tuned per-resource w_t.
    [+] State the formal condition under which attacker success alpha = 0 as a function of (w_t, attacker polling rate, D).
[+] The framework becomes the vehicle that demonstrates the measurement, not the headline.

----------------------------
WHAT IS IN HERE TODAY
----------------------------

[+] [new_paper/code/exposure_sim/](new_paper/code/exposure_sim/) - a dependency-free local simulator of the attacker-vs-defender timing race.
    [+] [model.py](new_paper/code/exposure_sim/model.py) - one-episode physics: deletion, deallocation delay D, attacker polling, defender action at w_t.
    [+] [experiment.py](new_paper/code/exposure_sim/experiment.py) - Monte Carlo sweeps with 95% confidence intervals, plus the adaptive w_t policy.
    [+] [__main__.py](new_paper/code/exposure_sim/__main__.py) - the runnable demo.
[+] [new_paper/code/tests/test_model.py](new_paper/code/tests/test_model.py) - deterministic tests that lock the model to the thesis's published Table 4 numbers (no network).
[+] [new_paper/paper/](new_paper/paper/) - outline, cross-cloud service mapping, baselines, and experiment-specific protocols and manuscript plans.

----------------------------
WHAT THE SIMULATOR SHOWS
----------------------------

[+] It reproduces the thesis V-shape EXACTLY for the calibrated profiles: light EBS ideal w_t = 5 min, heavy EBS ideal w_t = 10 min, both reaching alpha = 0; the alpha values at every w_t match Table 4 to the exact 1/7.
[+] It then extends the analysis with the attacker polling rate: a faster attacker re-opens the window the thesis claimed was safe, which is exactly the critique reviewer T3-2 raised.
[+] It demonstrates an adaptive w_t chosen from the deallocation-delay distribution instead of hand tuning.

----------------------------
HOW TO RUN
----------------------------

[+] From the code directory:
    cd new_paper/code
    python -m exposure_sim
[+] Run the tests (proves the model matches the published numbers):
    cd new_paper/code
    python -m pytest -q
[+] Results are written to new_paper/results/sweep.csv.

----------------------------
HONESTY / SAFETY NOTES
----------------------------

[+] The deallocation-delay numbers in the simulator are ILLUSTRATIVE, calibrated to reproduce the thesis table. They are NOT measured AWS ground truth. Measuring the real distribution on AWS accounts we own is the next step (Track A1 in the plan).
[+] No active scanning, enumeration, or probing of any domain. Everything here is local simulation, per [AGENTS.md](AGENTS.md).

----x----x----x----x----x----
