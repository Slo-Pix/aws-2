----------------------------
FORMAL MODEL OF THE DEALLOCATION RACE
----------------------------

[+] Purpose: give the reclaim race a formal footing so the contribution is a PROVABLE timing result, not an AWS orchestration. This is Piece B of the novelty reframe; the algorithm it justifies is in [new_paper/paper/wait-time-algorithm.md](new_paper/paper/wait-time-algorithm.md) and implemented in [new_paper/code/exposure_sim/](new_paper/code/exposure_sim/).
[+] Everything here is stated so the simulator VALIDATES it: each quantity maps to a variable in [model.py](new_paper/code/exposure_sim/model.py) / [dart.py](new_paper/code/exposure_sim/dart.py), and every closed form is checked against the head-to-head numbers in [new_paper/results/headtohead.csv](new_paper/results/headtohead.csv).
[+] Deallocation delays are ILLUSTRATIVE (calibrated to the thesis). The theorems are distribution-agnostic; only the plugged-in numbers are placeholders until D is measured on owned AWS accounts.

----x----x----x----x----x----

----------------------------
NOTATION AND ASSUMPTIONS
----------------------------

[+] t = 0 : the organization deletes the resource. The defender learns this instantly and privately from the CloudTrail delete event. The attacker does NOT observe t = 0.
[+] D >= 0 : the deallocation delay. The reclaimable name returns to the shared pool at t = D. Before D nobody (attacker or defender) can recreate the name. D is a random variable with CDF F(x) = P(D <= x) and density f; a deterministic delay is the special case F = 1{x >= D}.
[+] Attacker: polls to reclaim on a periodic schedule {phi + k*a : k = 0, 1, 2, ...}, where a > 0 is the poll interval (rate lambda = 1/a) and the phase phi is unknown. The simulator uses phi = 0; the robustness bounds below take phi ~ Uniform[0, a). A poll at time s succeeds iff s >= D and the defender does not already hold the name.
[+] Defender: a policy is a set of reclaim attempt times W = {w_1 < w_2 < ...}. An attempt at time w succeeds iff w >= D (the attempt itself is the freeness test: create-bucket / associate-address / Route 53 upsert). The defender SECURES the name at

```
t_secure = min { w_i in W : w_i >= D }        (t_secure = +inf if no such w_i)
```

[+] H : the observation horizon. Whoever secures the name at the earliest time >= D holds it; ties go to the defender (it owns the private clock). Once the defender secures, the attacker's control ends.

[+] Two random outcomes per episode (one deletion):
    [+] permanent takeover: t_secure = +inf, i.e. the defender never issues an attempt >= D. The attacker holds the name for the rest of the horizon.
    [+] transient takeover: the attacker reclaims at some poll in [D, t_secure), but the defender takes it back at t_secure. The exposure time is tau = t_secure - (first attacker success).

----x----x----x----x----x----

----------------------------
THE ATTACKER SUCCESS FUNCTION (SINGLE-SHOT DEFENDER)
----------------------------

[+] The thesis / paper policy is a single hand-tuned attempt, W = {w_t}. Two cases:
    [+] w_t >= D : the defender secures at w_t; the attacker can only succeed on polls in [D, w_t).
    [+] w_t <  D : the single attempt fires too early and fails; the defender never retries, so the attacker secures at its first poll >= D and holds permanently.

[+] Discrete success count (matches the simulator exactly, phi = 0). With N(a, H) = floor(H/a) + 1 total attacker polls in [0, H]:

```
S(w_t, a, D) = | { k >= 0 : D <= k*a <  w_t } |     if w_t >= D
             = | { k >= 0 : D <= k*a <= H   } |     if w_t <  D

alpha(w_t, a, D) = S(w_t, a, D) / N(a, H)      (per-attempt success ratio; = EpisodeResult.alpha)
```

[+] alpha is the thesis's original metric (it reproduces Table 4 exactly, see the tests). It is diluted by H, so the decision-relevant quantity we analyse is the per-episode takeover probability

```
p_take(w_t) = P( S(w_t, a, D) >= 1 )        (probability the attacker reclaims at least once)
```

[+] Reporting p_take rather than alpha also answers the "metric justification" review point (Theme 8): p_take has an operational meaning (episodes lost), whereas alpha depends on the arbitrary horizon.

----x----x----x----x----x----

----------------------------
THEOREM 1 - THE alpha = 0 CONDITION, AND WHY IT IS FRAGILE
----------------------------

[+] Theorem 1 (deterministic D, single shot). alpha(w_t, a, D) = 0 if and only if

```
w_t >= D   AND   there is no attacker poll in [D, w_t),  i.e.  no k with D <= k*a < w_t.
```

[+] Proof.
    [+] (if) If w_t >= D the defender secures at w_t, so the only candidate successes are polls in [D, w_t); if that interval holds no poll then S = 0, hence alpha = 0.
    [+] (only if) If w_t < D the defender never secures; the poll at k* = ceil(D/a) satisfies k*·a in [D, H] for H >= D, so S >= 1. If instead w_t >= D but some poll k·a lies in [D, w_t), that poll succeeds, so S >= 1. Either way alpha > 0. Contrapositive gives the claim. QED

[+] Corollary (the fragility, made precise). With phi = 0 the first poll at or after D is p*(D) = ceil(D/a)*a. The set of static wait times achieving alpha = 0 is the interval

```
W0(D) = [ D , p*(D) ]        of width   p*(D) - D  <  a.
```

[+] Two consequences that are exactly the reviewer critiques:
    [+] Its LOCATION depends on the unknown D. A w_t tuned for one D leaves the safe interval as soon as D drifts by more than p*(D) - D.
    [+] Its WIDTH is below a and shrinks to 0 as the attacker speeds up (a -> 0). So no static w_t with any positive safety margin survives a fast attacker: this is the formal statement of "w_t is fragile / deallocation timing is unpredictable."

[+] Simulator check. Heavy D = 7.5, a = 5: p*(D) = 10, W0 = [7.5, 10], so w_t = 10 gives alpha = 0 (thesis "ideal"). Drop to a = 1: p*(7.5) = 8, W0 = [7.5, 8], and w_t = 10 now admits polls at 8 and 9 in [7.5, 10) -> alpha > 0. The demo reports alpha = 0.06 at a = 1, exactly this effect.

----x----x----x----x----x----

----------------------------
RANDOM DEALLOCATION: PERMANENT AND TRANSIENT TAKEOVER
----------------------------

[+] Now let D be random. For the single-shot policy the permanent-takeover probability is the survival function of D at w_t:

```
P_perm(w_t) = P(D > w_t) = 1 - F(w_t).
```

[+] Simulator check (Gaussian D, clamped): heavy N(7.5, 2), w_t = 10 -> 1 - Phi(1.25) = 0.106; observed permanent rate 10.1-11.2 percent across attacker speeds. Light N(3, 1), w_t = 5 -> 1 - Phi(2) = 0.023; observed 2.1-2.4 percent.

[+] Transient takeover. Condition on w_t >= D and let L = w_t - D be the exposure window. For a periodic attacker with unknown phase Uniform[0, a), the probability of at least one poll in a window of length L <= a is exactly L/a; for a Poisson attacker of rate 1/a it is 1 - exp(-L/a) <= L/a. Either way

```
P( >= 1 poll in a window of length L )  <=  L / a.
```

[+] Total per-episode takeover probability for the single shot (union over the permanent and transient events):

```
p_take(w_t)  =  (1 - F(w_t))                          [permanent]
             +  E[ min(1, (w_t - D)/a) ; D <= w_t ]   [transient]
```

[+] Collapse under a fast attacker. As a -> 0 the transient term tends to F(w_t) (every episode with D <= w_t is taken during the wait), so

```
lim_{a -> 0}  p_take(w_t)  =  (1 - F(w_t)) + F(w_t)  =  1     for any fixed w_t.
```

[+] This is why BOTH single-shot policies collapse when the attacker speeds up, and it predicts the measured numbers:
    [+] static w_t (paper): heavy w_t = 10 goes 20.8 -> 88.0 -> 97.4 percent takeover at 5 min / 1 min / 15 s.
    [+] blind p95 (w_t = F^{-1}(0.95)): fixes P_perm = 0.05 but the transient term still tends to 0.95, so it goes 95.8 -> 95.4 -> 99.6 percent. Picking a better single number does not help; the single SHOT is the problem.

----x----x----x----x----x----

----------------------------
DART: POLICY AND GUARANTEES
----------------------------

[+] DART issues a schedule that covers the support of D at spacing delta and RETRIES until success:

```
W = { w_0, w_0 + delta, w_0 + 2*delta, ... }   over the estimated support [lo, hi],
then geometric backoff beyond hi,   with   delta = epsilon * a_min.
```

[+] Lemma (bounded exposure). If D in [lo, hi] then the securing time satisfies t_secure - D <= delta.
    [+] Proof. D lies in some gap (w_{i-1}, w_i] with w_i - w_{i-1} = delta; the first attempt >= D is w_i, so t_secure - D <= w_i - w_{i-1} = delta. QED

[+] Theorem 2 (bounded takeover). For any attacker with poll interval a >= a_min, choosing delta = epsilon * a_min gives, whenever D in [lo, hi],

```
p_take^DART  <=  L / a   with   L <= delta
             <=  delta / a  <=  delta / a_min  =  epsilon.
```

    [+] Proof. By the Lemma the exposure window has length L <= delta. By the window bound above, P(>=1 attacker poll in it) <= L/a <= delta/a. Since a >= a_min, delta/a <= delta/a_min = epsilon. QED

[+] Theorem 3 (no permanent takeover). If the schedule reaches beyond the largest plausible D within the horizon (the backoff tail does), then t_secure < +inf almost surely, so P_perm^DART = 0. Retrying until success removes the catastrophic tail entirely.

[+] Theorem 4 (attempt-optimality). Guaranteeing an attempt within delta above every D in [lo, hi] is exactly a delta-covering of the interval; the minimum number of points is ceil((hi - lo)/delta), attained by EVEN spacing. So DART's uniform grid is attempt-optimal for a given (support, delta).

[+] Proposition (where to start). The first attempt w_0 trades a wasted early call (cost c_u) against exposure (cost c_o = value * attacker rate). Minimising the expected cost is the newsvendor / critical-fractile problem; the optimum is the quantile level c_u / (c_u + c_o) of the estimated D. The thesis p95 is the single special case c_u/(c_u + c_o) = 0.95; DART both generalises and justifies it.

[+] Simulator check. DART holds permanent rate at 0.0 percent in every cell (Theorem 3). With delta = epsilon*a_min = 0.05 * 60 s = 3 s and a_min = 60 s: at a = 5 min and 1 min (a >= a_min) heavy takeover is 0.5 and 3.4 percent, both under epsilon = 5 percent (Theorem 2). At a = 15 s the attacker is FASTER than a_min, so the guarantee does not apply; the loose bound is delta/a = 0.05/0.25 = 0.20, and the observed 12.9 percent sits below it. Tightening a_min to 15 s restores p_take <= epsilon at the cost of more (cheap) attempts.

----x----x----x----x----x----

----------------------------
CONSISTENCY WITH THE SIMULATOR
----------------------------

[+] Symbol -> code mapping:

```
D        <-> dealloc_delay_min           (ResourceProfile.sample_deallocation)
a        <-> attacker_interval_min        (attacker_attempt_times)
w_t / W  <-> defender_times               (static_times / blind_p95_times / dart_times)
t_secure <-> first defender attempt >= D  (simulate_policy)
alpha    <-> EpisodeResult.alpha          (successes / attempts)
p_take   <-> HeadToHeadRow.takeover_rate
P_perm   <-> HeadToHeadRow.permanent_rate
tau      <-> control_time_min / mean_tau_min
```

[+] Predicted vs observed (headtohead.csv):

```
quantity                         predicted      observed
P_perm static heavy w_t=10       1-Phi(1.25)=.106   .101-.112
P_perm static light w_t=5        1-Phi(2.00)=.023   .021-.024
p_take single-shot as a->0       -> 1               .974-.996 at 15 s
P_perm DART (Theorem 3)          0                  .000 (all cells)
p_take DART, a>=a_min (Thm 2)    <= .05             .005, .034
p_take DART, a<a_min (15 s)      <= delta/a = .20   .072 (light), .129 (heavy)
```

[+] Every prediction is matched, so the formal model is not decorative: it explains the measured behaviour and the algorithm is derived from it.

----x----x----x----x----x----

----------------------------
THEORY FAMILIES TO CITE (PRIMARY SOURCES, NOT FABRICATED)
----------------------------

[+] Do NOT ship invented references. Each result below rests on an established, citable family; cite the primary source when the manuscript is assembled:
    [+] void / interval probability of a renewal or Poisson process (the L/a and 1 - exp(-L/a) window bounds).
    [+] newsvendor / critical-fractile rule from inventory theory (the start quantile).
    [+] interval covering / inspection-and-covering scheduling (Theorem 4 minimum attempts).
    [+] Robbins-Monro (1951) stochastic approximation for O(1) online quantile tracking of D.
    [+] Kaplan-Meier / Turnbull interval-censored survival estimation (recovering F from the bracketing attempts).
    [+] exponential (geometric) backoff for the tail schedule.

----x----x----x----x----x----

----------------------------
ASSUMPTIONS AND LIMITATIONS
----------------------------

[+] A failed reclaim attempt is safe and side-effect-free. True for the AWS primitives in scope (create-bucket, associate-address, Route 53 upsert/delete); if a class has a costly failed attempt, raise the start quantile so early misses are rare.
[+] The epsilon bound holds only while D lies in the estimated support [lo, hi] and the attacker polls no faster than a_min. Both are stated defensive parameters, not claims about all attackers; the backoff tail handles support violations but without the epsilon guarantee there.
[+] The attacker phase is unknown; the bound uses the worst tolerable phase (uniform), which upper-bounds the exact periodic case.
[+] D is treated as independent across episodes; provider-side batching could correlate deallocations. Per-class, per-region estimation keeps the support tight and the assumption reasonable, but measuring the real D process on owned accounts is the outstanding empirical step.

----x----x----x----x----x----
