# SUPERSEDED: canary-web attempt 1

FAILED its gate: the namespaced bucket's native endpoint served the exact marker, but the positive hostname-routing control (ordinary bucket named exactly like its hostname, direct CNAME) returned HTTP 307 for the whole 120 s poll horizon (ns custom hostname also 307), so the harness could not distinguish routing from propagation. The 307 Location header was not captured.
Changes before the re-run: capture response Location/x-amz headers and a 300-byte body head per observation; website poll horizon 120 s -> 900 s (S3 documents DNS propagation delays for new buckets); record http_status on website create events. Preserved unmodified.
