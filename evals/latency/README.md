# Enforcement latency

## Reproduce

```
python scripts/benchmark_latency.py --protocol appendix-d \
    --output /tmp/latency.json
```

Implements the protocol documented in Appendix C of the paper: 20,000 timed
iterations after 500 warmup iterations, nearest-rank percentiles, five
independent repetitions reporting the median and the range across repetitions,
the admit path enforced (the run aborts if any timed call fails to reach an
admit decision through all six conditions), and the session rebuilt every 20
actions outside the timed region because budget consumption accumulates. (The
CLI value and the result metadata keep the earlier name `appendix-d`.) Write to a
scratch path, as above, so the committed results stay as they are.

Measures the in-process authorization path only. Excludes model inference,
network round-trips, remote PDP retrieval and evidence-sink I/O. Absolute values
are hardware-dependent; each result file records the host, the CPython version,
the exact command, a UTC timestamp and the commit, which refers to the
development repository.

The legacy `--protocol legacy` mode is retained for backwards compatibility but
**does not** reproduce the reported figures: its fixture sets
`max_blast_radius=0.5` while each timed action consumes `blast_radius=0.1`, so
the budget exhausts after five admits and every later `pdp.evaluate()` returns
on the "budget exhausted" fast path. It measures the deny path.

## Which file the manuscript reports

Section 6.7 and Appendix C report `results/latency_revision_linux.json`:
Intel Xeon @ 2.10 GHz, 4 vCPU, Linux, CPython 3.13.16, measured on 23 October 2026 on the code the revised manuscript describes.
Full admissibility takes 0.062 ms at the median below the approval threshold
(p99 0.152 ms) and 0.075 ms with an approval token verified (p99 0.213 ms); the
file gives every figure with its range over the five repetitions.

The other files are the preprint's measurements on a laptop (Intel Core i5-1245U,
Windows 11, CPython 3.11.9): `results/latency_appendix_d.json` (idle host) and two
runs on a loaded host. Appendix C names `latency_appendix_d.json` as the fourth execution, the
preprint's in-protocol run (0.049 ms p50, 0.240 ms p99); no figure of Section 6.7
comes from these files.

## Load sensitivity

The protocol requires an idle host. Two further runs on the same machine under
load gave:

| Execution | Full admissibility p50 | Full admissibility p99 |
|---|---|---|
| `latency_appendix_d.json` (preprint laptop, idle) | 0.049 | 0.240 |
| `latency_appendix_d_rerun.json` (loaded) | 0.091 | 0.427 |
| `latency_appendix_d_rerun2.json` (loaded) | 0.083 | 0.345 |

Roughly a factor of two in both statistics. The loaded runs are committed as
evidence of the spread; they are **not** the basis for any figure in the paper.

A loaded host shifts both statistics, so a median is a property of the host and
its load as much as of the code; the manuscript reports the idle-host file only.
