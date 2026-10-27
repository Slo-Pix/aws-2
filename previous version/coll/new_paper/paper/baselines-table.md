----------------------------
BASELINES COMPARISON
----------------------------

[+] Purpose: answer the "no baselines / weak related-work positioning" reviewer concern by stating exactly what we compare against and what each baseline cannot do that our exposure-window + adaptive-timing approach can.
[+] Axes: Detects dangling? Prevents reclaim? Closes the [D, w_t) window? Provider-agnostic? Needs no per-resource hand tuning?

----------------------------
COMPARISON TABLE
----------------------------

[+] Baseline                         : Detect | Prevent reclaim | Closes window | Provider-agnostic | No hand-tuning
[+] CT-log / DNS dangling scanners   : yes    | no              | no            | yes               | yes
[+] Cloud posture (e.g. Prisma Cloud): yes    | partial         | no            | partial           | no
[+] CloudFront alternate-domain claim: no     | partial         | partial       | no                | yes
[+] Safe-delete hook (pre-delete DNS): no     | yes             | yes (if used) | no                | no
[+] Thesis framework (static w_t)    : yes    | yes             | partial       | no                | no
[+] THIS WORK (measured D + adaptive): yes    | yes             | yes           | yes (by design)   | yes

----------------------------
WHAT EACH BASELINE MISSES
----------------------------

[+] CT-log / DNS scanners: detection only and reactive; they find a takeover after the window has already opened and say nothing about how long it stays open.
[+] Cloud posture tools: flag misconfigurations but do not model or close the deletion-to-reclaim race; remediation timing is left to the operator.
[+] CloudFront alternate-domain claiming: a single-service mitigation; does not generalize across resource types or providers.
[+] Safe-delete pre-delete hook: strong when developers use it, but requires changing every delete path and offers no protection for already-orphaned resources; no measurement of the residual window.
[+] Thesis framework: closes the window only if the static, hand-tuned w_t happens to exceed the true D and the attacker polls slowly; our simulator shows an aggressive attacker reopens it.

----------------------------
THE DIFFERENTIATOR
----------------------------

[+] Only this work quantifies the exposure window D empirically and then sets w_t adaptively from that distribution, giving a stated alpha = 0 condition rather than a hand-tuned guess.
[+] That combination (measurement + adaptive timing + provider-agnostic) is the novel cell no existing baseline occupies.

----x----x----x----x----x----
