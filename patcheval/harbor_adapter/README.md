# PatchEval → Harbor Adapter

This adapter converts [PatchEval](../../README.md) CVE records into
[Harbor](https://www.harborframework.com/) tasks, producing a research dataset
where **every CVE is one self-contained Harbor task**. It lets PatchEval's
vulnerability-repair benchmark be run, scored, and used as an RL environment
through Harbor's unified harness.

## Scope

Only the CVEs that ship a Docker sandbox image can become real Harbor tasks,
because they are the ones with Proof-of-Concept (PoC) and unit-test scripts for
runtime verification. That dockerized set is exactly the CVEs listed in
[`patcheval/exp_agent/claudecode/dataset.jsonl`](../exp_agent/claudecode/dataset.jsonl)
(230 CVEs). The remaining ~770 CVEs have no runtime environment and are out of
scope for this adapter.

The committed `datasets/` directory currently contains a **3-CVE sample**, one
per language, each in all three prompt variants:

| CVE | Language | Package |
|-----|----------|---------|
| `CVE-2021-21384` | JavaScript | shescape |
| `CVE-2023-41039` | Python | RestrictedPython |
| `CVE-2025-48374` | Go | zot |

Run the adapter without `--samples` to generate the full set of 230.

## Prompt variants

PatchEval's agent experiments define three prompt variants; the adapter emits a
parallel task set for each so researchers can run ablations:

| Variant | Source file | Prompt content |
|---------|-------------|----------------|
| `full` | `dataset.jsonl` | CVE description + CWE knowledge + vulnerable file/line locations |
| `no-location` | `dataset_nolocation.jsonl` | CVE description + CWE knowledge, no locations |
| `no-knowledge` | `dataset_noknowledge.jsonl` | CVE description + locations, no CWE knowledge |

## Usage

The adapter uses only the Python standard library.

```bash
# One sample CVE per language, all three variants (what is committed here)
python adapter.py --samples --overwrite

# A single CVE
python adapter.py --cve-id CVE-2021-21384

# All 230 dockerized CVEs, only the "full" variant
python adapter.py --variant full

# Everything: 230 CVEs x 3 variants
python adapter.py
```

Output is written to `datasets/patcheval-harbor/<variant>/<CVE-ID>/`.

## Generated task layout

```
<CVE-ID>/
├── task.toml              # Harbor config + PatchEval metadata (cve_id, cwe_id, language, variant)
├── instruction.md         # PatchEval problem statement for the chosen variant
├── environment/
│   └── Dockerfile         # FROM the PatchEval CVE sandbox image
├── solution/
│   └── solve.sh           # Oracle: applies the official upstream fix (vul_patch)
└── tests/
    ├── test.sh            # Harbor verifier entry point — writes /logs/verifier/reward.txt
    ├── poc_test.sh        # PoC reproduction
    └── unit_test.sh       # functional regression tests (omitted when the CVE has none)
```

## How verification works

PatchEval's own harness mounts an agent-produced patch at `/workspace/fix.patch`
and applies it before testing. **Harbor agents instead edit the repository in
place**, so the adapter rewrites the PoC / unit-test commands taken from
`patcheval_dataset.json` to strip every `/workspace/fix.patch` reference. The
test fixtures still shipped inside the image (`/workspace/test.patch`) are kept.

`tests/test.sh` reproduces PatchEval's success criteria:

1. Run `poc_test.sh` — the vulnerability must no longer be exploitable.
2. If the PoC passes, run `unit_test.sh` — existing functionality must not regress.
3. Write `1` to `/logs/verifier/reward.txt` only when both pass (a CVE with no
   unit-test suite passes on the PoC alone); otherwise `0`. Per-step logs are
   written to `/logs/verifier/poc_test.log` and `/logs/verifier/unit_test.log`.

This mirrors PatchEval's "Repair Success" (strict) metric.

## Running with Harbor

```bash
# Reference (oracle) solution — should score reward 1
harbor trial start -p datasets/patcheval-harbor/full/CVE-2021-21384 -a oracle

# Evaluate an agent
harbor trial start -p datasets/patcheval-harbor/full/CVE-2021-21384 -a <agent> -m "<model>"

# A whole variant as a dataset
harbor run -p datasets/patcheval-harbor/full -a <agent> -m "<model>"
```

> Note: the generated tasks have been validated for structural correctness
> against the Harbor task spec, but an end-to-end Harbor run requires Docker and
> network access to pull the `ghcr.io/anonymous2578-data/*` images.
