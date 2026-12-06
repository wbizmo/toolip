# Batch 17 benchmark evidence — December 2026

These files preserve synthetic benchmark results and their exact fixture provenance.
They are not a statement that every ecosystem produced a complete graph.

- [Repeated source and graph results](repeated-scale-20261205.jsonl): 50 original rows; source commit cf4541925ba12b1434323490582d81b3891acaa8; Render dep-dc9nvsgjo6nc7392jc00.
- [Polyglot results](polyglot-scale-20261206.jsonl): six recovered rows; source 3714bddc53402ecc12888c8c716f681acba4d9b6; Render dep-dcab3e17lnhs73atqbbg. Overall original harness failed a symlink assertion; corrected negative test passed later.
- [Graph campaign](graph-campaign-20261206.jsonl): 37 structured records preserving original measurements, exit codes, hardware and error outcomes; raw log archived at validation/batch17-remaining/graph-campaign-20261206.log in revision `validation/batch17-remaining-acceptance-20261205` (blob `d89b2418d21620373259e48fde233b43ada7c20d`); Render dep-dcab9g3rjlhs739h10qg.
- [Correction results](graph-correction-20261206.jsonl): four exact candidate measurements prior to full qualification; Render dep-dcabg6ojo6nc73aq15bg. Candidate source was subsequently formatted and qualified as tree 90e17fb79d103bc36f336b6f26554a13b1fe8f08.

The archived hosted qualification drivers are retained in the access-controlled validation repository, revision `447d57e7a55dfd3eeb39f969886868df16360ee0`. They are not redistributed as executable scripts in the public product repository: they rely on the isolated qualification host and its checkout layout. The existing public benchmark runner is `scripts/benchmark-dependency-graph.ts`, invoked using the documented benchmark:scale script. The archived drivers are batch17-remaining-graphs.mts, polyglot-scale.mts and qualify-batch17-repeated-scale.sh, under validation/stage-a-corrections in that revision. Reproduction of the exact hosted campaigns requires access to that archive. Do not run these workloads on a shared production server.
Exact artifact and fixture hashes are recorded in the original rows; no
unmeasured fields are inferred. See [benchmark report](../../BENCHMARKS.md).
