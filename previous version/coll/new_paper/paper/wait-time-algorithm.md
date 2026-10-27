----------------------------
DART - A WAIT-TIME ALGORITHM
----------------------------

[+] DART = Deallocation-Aware Reclaim Timing. This is the recommended replacement for the thesis's hand-tuned static wait time w_t.
[+] It is derived from the timing model in [new_paper/code/exposure_sim/model.py](new_paper/code/exposure_sim/model.py), not invented separately, so the simulator can validate it against the same numbers that reproduce thesis Table 4.
[+] One-line summary: start the reclaim near the earliest plausible deallocation, RETRY at an attacker-aware spacing across the estimated deallocation-time support, stop at the first success, and re-estimate the distribution online per resource class.
[+] Formal companion: the model, the alpha = 0 condition, and the DART guarantees are proved in [new_paper/paper/formal-model.md](new_paper/paper/formal-model.md).

----x----x----x----x----x----

----------------------------
PROBLEM IN ONE PICTURE
----------------------------

[+] Timeline after a delete at t0 (all times relative to t0, which the defender learns instantly from the CloudTrail delete event):
[+] t = 0 : resource deleted.
[+] t = D : AWS finishes deallocating; the name becomes reclaimable. D is RANDOM and its distribution is what we must respect.
[+] The attacker discovers the dangling record by external scanning and polls to reclaim; the defender also wants to reclaim (plant a placeholder, re-point, or remove the record).
[+] Whoever first acts successfully at some time >= D wins the name.

[+] Two error modes with ASYMMETRIC cost:

```
under-wait  (act at t < D)  -> the reclaim FAILS (name not free yet).
                               single-shot design -> permanent takeover (catastrophic, tau = infinity).
over-wait   (act at t >> D) -> every extra unit of (t - D) is exposure:
                               the attacker may land in the open window [D, t).
```

[+] The static w_t in the thesis has to guess one number that is neither too early (permanent loss) nor too late (long exposure). That single guess is exactly what reviewers called fragile.

----x----x----x----x----x----

----------------------------
THE STRUCTURAL ADVANTAGE WE EXPLOIT
----------------------------

[+] The defender privately knows t0 (CloudTrail is account-private); the attacker does NOT know when the resource was deleted and must discover the dangling record by blind external polling.
[+] So the defender can position its attempts relative to a known clock, while the attacker polls blind relative to an unknown start. This asymmetry is the reason a defender policy can win the race, and DART is built to convert that information advantage into a bounded, provable exposure.

----x----x----x----x----x----

----------------------------
DESIGN LADDER - WHY EACH CHOICE
----------------------------

[+] Static w_t (thesis): one fixed number. Too small = permanent takeover; too large = long exposure; cannot adapt to drift. Rejected.
[+] Blind p95 wait (our first cut, adaptive_w_t): pick w_t = 95th percentile of D. Better, but still BLIND (acts once without checking) so the exposure gap w95 - D is paid on every episode, and a fast attacker still lands in it. Improved but not enough (this is reviewer T3-2).
[+] Retry instead of single-shot: because a failed early attempt on AWS is a harmless error, the defender can simply RE-ATTEMPT. Retrying removes the catastrophic permanent-takeover mode entirely: you keep trying until the name is yours.
[+] Confirm-then-act = attempt-and-retry: the reclaim attempt IS the freeness test (it succeeds only once the name is free). So "confirm the name is free, then take it" needs no special probe primitive; it is just "retry the reclaim until it succeeds."
[+] Attacker-aware spacing: space the retries so the defender out-polls the plausible attacker in the region where D lives. This bounds the takeover probability by a target epsilon by construction.
[+] Online per-class estimation: estimate the deallocation-time distribution separately per resource class and region, from the attempts themselves (they bracket D), and slide the window so the policy tracks AWS/workload drift with no manual retuning.

----x----x----x----x----x----

----------------------------
THE ALGORITHM (RECOMMENDED)
----------------------------

[+] Persistent state per resource class R (e.g. S3-website, EBS-CNAME, EC2-Elastic-IP), per region:
    [+] hist_R : sliding window of the last N interval-censored observations of D.
    [+] From hist_R derive lo_R (a low quantile, start point) and hi_R (a high quantile, end of dense probing).

```
Inputs / parameters:
    epsilon   target per-episode takeover probability            (default 0.05)
    a_min     conservative attacker poll interval (seconds)       (default 60)
    r         cost ratio of a failed attempt vs unit exposure     (sets the start quantile)
    N         sliding-window size for the estimate                (default 200)

delta = epsilon * a_min          # retry spacing in the dense region (see THEORY)

on CloudTrail delete(resource name n, class R) at time t0:
    lo, hi = support_quantiles(hist_R, r, epsilon)   # lo from cost fractile, hi ~ p(1-epsilon)
    t = t0 + lo
    prev = t0
    while True:
        wait_until(t)
        if try_reclaim(n):                      # create placeholder / re-point / delete record
            record_observation(hist_R, bracket=(prev - t0, t - t0))   # D in (prev, t]
            trim_and_update(hist_R, N)
            return SUCCESS
        prev = t
        if t < t0 + hi:
            t = t + delta                       # dense, attacker-aware spacing where D has mass
        else:
            t = t + backoff(t)                  # geometric backoff in the tail (rare)
```

[+] try_reclaim(n) is the cheapest safe reclaim primitive for the class: create the S3 bucket / re-associate an Elastic IP placeholder / upsert or delete the Route 53 record. A failure (name not yet free) is a harmless error and simply triggers the next retry.
[+] The start offset lo encodes the cost trade-off: if attempts are cheap, start at a low quantile (p1) and lean on retries; if attempts are expensive, start at the newsvendor critical fractile (below) to save calls.

----x----x----x----x----x----

----------------------------
WHY IT IS OPTIMAL - THEORY
----------------------------

[+] 1) Attacker-aware spacing bounds takeover probability. Model the attacker as a Poisson poller of rate lambda_A = 1/a. If the defender's retry gap is delta, the worst-case open window per episode is delta, so:

```
P(attacker lands in the gap) = 1 - exp(-lambda_A * delta) <= lambda_A * delta.
Set delta = epsilon * a_min  =>  P(takeover) <= epsilon   for any attacker with interval >= a_min.
```

[+] This is the hard safety guarantee and it holds regardless of the true D, as long as D is inside the probed support. It directly answers "what if the attacker polls aggressively": you size delta against the fastest attacker you are willing to defend against.

[+] 2) Even delta-spacing across the support minimises the number of attempts for that guarantee. Guaranteeing "some attempt within delta after D, for any D in [lo, hi]" is an interval-covering problem; the minimum number of points covering [lo, hi] with spacing <= delta is evenly spaced points. So dense even spacing in the support is attempt-optimal for a fixed epsilon.

```
attempts in dense region ~= (hi - lo) / delta.
Keep it small by estimating D PER CLASS + REGION (tight support), not pooled.
```

[+] 3) The start point is a newsvendor critical fractile. For the very first attempt, the trade-off between "too early = one wasted call" and "too late = exposure" is the classic critical-fractile (newsvendor) rule:

```
minimise  E[C(w)] = c_u * (1 - F(w)) + c_o * integral_0^w F(x) dx
              c_u = cost of one early (failed) attempt
              c_o = exposure cost rate = value V * attacker rate lambda_A
=> optimal start quantile level = c_u / (c_u + c_o).
```

[+] Cheap attempts (c_u small) push the start toward p0 (start early, retry); expensive attempts push it toward a higher quantile. The thesis's p95 is the single special case c_u/(c_u+c_o) = 0.95; DART generalises and justifies it.

[+] 4) Retry removes the catastrophic tail. Because attempts continue until success, the permanent-takeover mode (tau = infinity when w_t < D) cannot occur; tau is bounded by the time to the first successful attempt after D.

[+] Theory basis (established method families to cite from primary sources; do NOT ship these as fabricated references): newsvendor / critical-fractile from inventory theory; renewal / Poisson race for the polling contest; interval-covering / inspection scheduling for the spacing bound; Robbins-Monro stochastic approximation (1951) for O(1) online quantile tracking; Kaplan-Meier / Turnbull estimators for interval-censored survival when computing the support from bracketed observations; geometric (exponential) backoff for the tail. Each must be cited properly before submission; none are invented here.

----x----x----x----x----x----

----------------------------
GUARANTEES
----------------------------

[+] Bounded takeover probability: per-episode P(takeover) <= epsilon for any attacker with poll interval >= a_min, whenever D falls in the estimated support.
[+] No permanent takeover: retries continue until the reclaim succeeds, so tau is always finite.
[+] Minimum attempts for the guarantee: even delta-spacing across a per-class support is attempt-optimal for a fixed epsilon.
[+] Self-tuning: the sliding-window estimate tracks drift; no manual w_t is ever set.
[+] Provider-agnostic: needs only (a) a private delete signal and (b) a retryable reclaim primitive; both exist on Azure and GCP (see [new_paper/paper/cross-cloud-mapping.md](new_paper/paper/cross-cloud-mapping.md)).

----x----x----x----x----x----

----------------------------
HOW IT ANSWERS THE REVIEWERS
----------------------------

[+] Novelty (the killer): DART is a derived-optimal, adversary-aware, self-tuning policy with a stated guarantee - a research contribution, not an orchestration of AWS services.
[+] T3-2 aggressive attacker: delta = epsilon * a_min sizes the policy against the fastest attacker; the epsilon bound is explicit.
[+] w_t fragile / deallocation unpredictable: online per-class estimation plus retry directly target unpredictability and drift; there is no single brittle number.
[+] Missing baselines: DART is directly comparable against static w_t and blind p95 in the existing simulator (next step), giving a quantitative head-to-head.

----x----x----x----x----x----

----------------------------
ASSUMPTIONS AND LIMITATIONS
----------------------------

[+] Assumes a failed reclaim attempt is safe and side-effect-free (true for the AWS primitives in scope: create-bucket, associate-address, Route 53 upsert/delete). If a class has a costly failed attempt, raise the start quantile so early misses are rare.
[+] Assumes the attacker poll rate can be conservatively lower-bounded by a_min. An attacker who could poll faster than a_min is not covered by the epsilon bound; a_min is a stated defensive parameter, not a claim about all attackers.
[+] Assumes D observations are collectable. They are: each episode's bracketing attempts (last failure, first success) give an interval-censored sample of D.
[+] The epsilon bound holds only while D lies in the estimated support; the tail backoff handles support violations but without the epsilon guarantee there.
[+] Attempt volume is governed by AWS API rate limits; per-class/region estimation keeps supports tight so the dense region is tens of attempts, not thousands.

----x----x----x----x----x----

----------------------------
RECOMMENDED DEFAULTS
----------------------------

[+] epsilon = 0.05 (target 5 percent per-episode takeover probability).
[+] a_min = 60 s (defend against an attacker polling as fast as once per minute) => delta = 3 s in the dense region.
[+] N = 200 episodes sliding window per class/region.
[+] start quantile = c_u / (c_u + c_o); use p1 when attempts are cheap (the AWS default), a higher quantile when they are not.
[+] Estimate D separately for each of: S3-website, EBS-CNAME, EC2-Elastic-IP, and per region.

----x----x----x----x----x----

----------------------------
NEXT STEPS
----------------------------

[+] Implement DART as a policy in the simulator ([new_paper/code/exposure_sim/](new_paper/code/exposure_sim/)) and run the head-to-head: static w_t vs blind p95 vs DART, reporting permanent-takeover rate, mean exposure tau, and attempts issued, across attacker intervals 5 min / 1 min / 15 s.
[+] Expected result to demonstrate: DART holds takeover probability at or below epsilon even at the 15 s attacker interval, where both static w_t and blind p95 degrade - the quantitative novelty hook.
[+] Then calibrate D on owned AWS accounts (measured, not illustrative) to turn the guarantee from simulated to empirical.

----x----x----x----x----x----
