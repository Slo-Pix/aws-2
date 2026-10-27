Measured deallocation delays (bracket-midpoint estimate):

| Cell | n | mean D | sd | p95 D | horizon |
| --- | ---: | ---: | ---: | ---: | ---: |
| S3 name | 45 | 60.09 min | 0.35 min | 60.45 min | 75 min |
| Elastic Beanstalk CNAME | 15 | 3.14 min | 0.37 min | 3.45 min | 20 min |

Head-to-head (takeover rate / permanent-takeover rate / defender attempts). Safe-delete responder latency L = 1 min:

| Cell | Attacker poll | No defense | Static w_t (tuned to mean D) | Blind p95 | Safe-delete | DART |
| --- | --- | --- | --- | --- | --- | --- |
| S3 name | 5 min | 100% / 100% / 0 | 91% / 51% / 1 | 46% / 6% / 1 | 0% / 0% / 1 | 1% / 0% / 74 |
| S3 name | 1 min | 100% / 100% / 0 | 90% / 50% / 1 | 46% / 7% / 1 | 0% / 0% / 1 | 1% / 0% / 74 |
| S3 name | 15 s | 100% / 100% / 0 | 90% / 49% / 1 | 94% / 6% / 1 | 0% / 0% / 1 | 4% / 0% / 73 |
| Elastic Beanstalk CNAME | 5 min | 100% / 100% / 0 | 51% / 51% / 1 | 6% / 6% / 1 | 0% / 0% / 1 | 0% / 0% / 78 |
| Elastic Beanstalk CNAME | 1 min | 100% / 100% / 0 | 85% / 50% / 1 | 41% / 7% / 1 | 0% / 0% / 1 | 1% / 0% / 78 |
| Elastic Beanstalk CNAME | 15 s | 100% / 100% / 0 | 85% / 49% / 1 | 89% / 6% / 1 | 0% / 0% / 1 | 4% / 0% / 77 |

Grace-period budget -- safe-delete / re-secure takeover rate vs responder latency L (worst-case 15 s attacker). Takeover is 0 while L < measured D:

| Responder latency L | S3 name (D~60 min) | Elastic Beanstalk CNAME (D~3 min) |
| ---: | ---: | ---: |
| 0.25 min | 0% | 0% |
| 1.00 min | 0% | 0% |
| 2.00 min | 0% | 0% |
| 3.00 min | 0% | 15% |
| 4.00 min | 0% | 95% |
| 5.00 min | 0% | 100% |
| 10.00 min | 0% | 100% |
| 30.00 min | 0% | 100% |
| 60.00 min | 17% | 100% |
| 75.00 min | 100% | 100% |
