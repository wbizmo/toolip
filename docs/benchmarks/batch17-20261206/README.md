# Batch 17 benchmark evidence — December 2026

These files preserve synthetic benchmark results and exact fixture-source copies.
They are not a statement that every ecosystem produced a complete graph.

- [Repeated source and graph results](repeated-scale-20261205.jsonl): 50 original rows; source commit cf4541925ba12b1434323490582d81b3891acaa8; Render dep-dc9nvsgjo6nc7392jc00.
- [Polyglot results](polyglot-scale-20261206.jsonl): six recovered rows; source 3714bddc53402ecc12888c8c716f681acba4d9b6; Render dep-dcab3e17lnhs73atqbbg. Overall original harness failed a symlink assertion; corrected negative test passed later.
- [Graph campaign](graph-campaign-20261206.log): original outcomes including timeouts, overflow and bounded results; Render dep-dcab9g3rjlhs739h10qg.
- [Correction results](graph-correction-20261206.jsonl): four exact candidate measurements prior to full qualification; Render dep-dcabg6ojo6nc73aq15bg. Candidate source was subsequently formatted and qualified as tree 90e17fb79d103bc36f336b6f26554a13b1fe8f08.

The source copies have a .txt suffix so they do not change the shipped CLI or
trusted scanner. To reproduce, inspect them, copy the relevant .mts fixture
into the scripts directory of an isolated checkout at the corresponding source
revision, install locked dependencies with scripts disabled, and use Node
24.22.1 with tsx. Do not run these workloads on a shared production server.
The repeated harness copy includes its original isolated qualification wrapper.
Exact artifact and fixture hashes are recorded in the original rows; no
unmeasured fields are inferred. See [benchmark report](../../BENCHMARKS.md).
