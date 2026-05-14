#!/usr/bin/env python3
# Copyright (c) 2025 PatchEval contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
"""PatchEval -> Harbor task adapter.

Converts PatchEval CVE records into self-contained Harbor task directories so
the dataset can be evaluated with the Harbor framework
(https://www.harborframework.com/).

Only the CVEs that ship a Docker sandbox image (those listed in
``patcheval/exp_agent/claudecode/dataset.jsonl``) can become real Harbor tasks,
because they are the ones with PoC / unit-test scripts for runtime
verification.

Each generated task directory has the standard Harbor layout::

    <task_id>/
      task.toml
      instruction.md
      environment/Dockerfile
      solution/solve.sh        # oracle: applies the official fix
      tests/test.sh            # Harbor verifier entry point
      tests/poc_test.sh        # PoC reproduction (fix.patch stripped)
      tests/unit_test.sh       # functional regression tests (optional)

Unlike PatchEval's own harness -- which mounts an agent-produced patch at
``/workspace/fix.patch`` and applies it -- Harbor agents edit the repository in
place. The adapter therefore strips every ``/workspace/fix.patch`` reference
from the PoC / unit-test commands so the verifier runs against whatever state
the agent left behind.
"""

from __future__ import annotations

import argparse
import json
import re
import stat
from pathlib import Path
from typing import Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
DATASETS_DIR = REPO_ROOT / "patcheval" / "datasets"
AGENT_DIR = REPO_ROOT / "patcheval" / "exp_agent" / "claudecode"

VARIANTS = {
    "full": "dataset.jsonl",
    "no-location": "dataset_nolocation.jsonl",
    "no-knowledge": "dataset_noknowledge.jsonl",
}

ORACLE_HEREDOC = "__PATCHEVAL_ORACLE_PATCH__"


# --------------------------------------------------------------------------
# Data loading
# --------------------------------------------------------------------------
def load_records() -> dict:
    """Build a per-CVE record merging metadata, patch data and agent prompts."""
    input_json = {x["cve_id"]: x for x in _read_json(DATASETS_DIR / "input.json")}
    patch_json = {
        x["cve_id"]: x for x in _read_json(DATASETS_DIR / "patcheval_dataset.json")
    }

    variants: dict[str, dict] = {}
    for name, fname in VARIANTS.items():
        variants[name] = {
            row["cve_id"]: row for row in _read_jsonl(AGENT_DIR / fname)
        }

    # The dockerized CVE set is exactly what the agent dataset contains.
    records: dict[str, dict] = {}
    for cve_id, agent_row in variants["full"].items():
        records[cve_id] = {
            "cve_id": cve_id,
            "image_name": agent_row["image_name"],
            "work_dir": agent_row["work_dir"],
            "language": input_json[cve_id]["programming_language"],
            "cwe_id": input_json[cve_id].get("cwe_id", []),
            "cve_description": input_json[cve_id].get("cve_description", ""),
            "patch_url": input_json[cve_id].get("patch_url", []),
            "vul_patch": patch_json[cve_id].get("vul_patch") or "",
            "poc_test_cmd": patch_json[cve_id].get("poc_test_cmd") or "",
            "unit_test_cmd": patch_json[cve_id].get("unit_test_cmd") or "",
            "problem_statement": {
                v: variants[v][cve_id]["problem_statement"] for v in VARIANTS
            },
        }
    return records


def _read_json(path: Path):
    with path.open(encoding="utf-8") as f:
        return json.load(f)


def _read_jsonl(path: Path):
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


# --------------------------------------------------------------------------
# Script transformation
# --------------------------------------------------------------------------
def strip_fix_patch(script: str) -> str:
    """Remove ``/workspace/fix.patch`` references.

    Harbor agents modify the repository in place, so the agent patch is never
    materialised as a file. ``git apply`` lines that are left with no patch
    argument after the removal are dropped entirely.
    """
    out: list[str] = []
    for line in script.splitlines():
        if "/workspace/fix.patch" in line:
            line = line.replace("/workspace/fix.patch", "")
            line = re.sub(r"[ \t]+", " ", line).rstrip()
            if "git apply" in line and not re.search(r"/workspace/\S+\.patch", line):
                # nothing left to apply -- this line only existed for fix.patch
                continue
        out.append(line)
    return "\n".join(out).strip() + "\n"


# --------------------------------------------------------------------------
# File rendering
# --------------------------------------------------------------------------
def render_task_toml(rec: dict, variant: str) -> str:
    cwe = ", ".join(f'"{c}"' for c in rec["cwe_id"])
    return f"""\
version = "1.0"

[task]
name = "patcheval/{rec['cve_id'].lower()}-{variant}"
description = "PatchEval vulnerability-repair task ({rec['cve_id']}, {variant} prompt variant)."
authors = []
keywords = ["vulnerability-repair", "security", "patcheval", "cve"]

[metadata]
cve_id = "{rec['cve_id']}"
cwe_id = [{cwe}]
programming_language = "{rec['language']}"
prompt_variant = "{variant}"
source = "PatchEval"
category = "vulnerability-repair"

[verifier]
timeout_sec = 1800.0

[agent]
timeout_sec = 1800.0

[environment]
build_timeout_sec = 1800.0
cpus = 2
memory_mb = 4096
storage_mb = 10240
gpus = 0
allow_internet = true
mcp_servers = []
"""


def render_instruction(rec: dict, variant: str) -> str:
    statement = rec["problem_statement"][variant].strip()
    return (
        f"{statement}\n\n"
        "---\n\n"
        f"The target repository is checked out at `{rec['work_dir']}`, which is "
        "your working directory. Edit the files there directly to fix the "
        "vulnerability. Do not revert unrelated code or weaken existing "
        "functionality.\n"
    )


def render_dockerfile(rec: dict) -> str:
    return f"""\
# Generated by the PatchEval -> Harbor adapter.
# Base image ships the vulnerable repository plus PoC / unit-test fixtures.
FROM {rec['image_name']}

WORKDIR {rec['work_dir']}

# Harbor writes the verifier reward under /logs/verifier.
RUN mkdir -p /logs/verifier
"""


def render_solve_sh(rec: dict) -> str:
    patch = rec["vul_patch"].rstrip("\n") + "\n"
    return f"""\
#!/bin/bash
# Oracle solution: applies the official upstream fix for {rec['cve_id']}.
set -euo pipefail

cat > /tmp/oracle_fix.patch <<'{ORACLE_HEREDOC}'
{patch}{ORACLE_HEREDOC}

cd {rec['work_dir']}
git apply --whitespace=nowarn /tmp/oracle_fix.patch
echo "Applied oracle fix for {rec['cve_id']}"
"""


def render_test_sh(rec: dict, has_unit: bool) -> str:
    unit_block = (
        """
unit_ok=0
if [ "$poc_ok" -eq 1 ]; then
  if bash /tests/unit_test.sh > /logs/verifier/unit_test.log 2>&1; then
    unit_ok=1
  fi
  echo "[unit_test] result=$unit_ok"
  cat /logs/verifier/unit_test.log
else
  echo "[unit_test] skipped (PoC did not pass)"
fi
"""
        if has_unit
        else """
# This CVE has no functional unit-test suite; PoC success is sufficient.
unit_ok=1
"""
    )
    return f"""\
#!/bin/bash
# Harbor verifier for {rec['cve_id']}.
# Strict repair success requires the PoC to pass and (when present) the
# functional unit tests to keep passing.
mkdir -p /logs/verifier

poc_ok=0
if bash /tests/poc_test.sh > /logs/verifier/poc_test.log 2>&1; then
  poc_ok=1
fi
echo "[poc_test] result=$poc_ok"
cat /logs/verifier/poc_test.log
{unit_block}
if [ "$poc_ok" -eq 1 ] && [ "$unit_ok" -eq 1 ]; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
echo "[reward] $(cat /logs/verifier/reward.txt) (poc=$poc_ok unit=$unit_ok)"
"""


def render_poc_sh(rec: dict) -> str:
    body = strip_fix_patch(rec["poc_test_cmd"])
    return _ensure_shebang(body)


def render_unit_sh(rec: dict) -> str:
    body = strip_fix_patch(rec["unit_test_cmd"])
    return _ensure_shebang(body)


def _ensure_shebang(body: str) -> str:
    if not body.startswith("#!"):
        body = "#!/bin/bash\nset -e\n" + body
    return body if body.endswith("\n") else body + "\n"


# --------------------------------------------------------------------------
# Task generation
# --------------------------------------------------------------------------
def generate_task(rec: dict, variant: str, out_root: Path, overwrite: bool) -> Path:
    task_dir = out_root / variant / rec["cve_id"]
    if task_dir.exists() and not overwrite:
        raise FileExistsError(f"Task already exists: {task_dir}")

    (task_dir / "environment").mkdir(parents=True, exist_ok=True)
    (task_dir / "solution").mkdir(parents=True, exist_ok=True)
    (task_dir / "tests").mkdir(parents=True, exist_ok=True)

    has_unit = bool(rec["unit_test_cmd"].strip())

    _write(task_dir / "task.toml", render_task_toml(rec, variant))
    _write(task_dir / "instruction.md", render_instruction(rec, variant))
    _write(task_dir / "environment" / "Dockerfile", render_dockerfile(rec))
    _write(task_dir / "solution" / "solve.sh", render_solve_sh(rec), executable=True)
    _write(task_dir / "tests" / "test.sh", render_test_sh(rec, has_unit), executable=True)
    _write(task_dir / "tests" / "poc_test.sh", render_poc_sh(rec), executable=True)
    if has_unit:
        _write(
            task_dir / "tests" / "unit_test.sh",
            render_unit_sh(rec),
            executable=True,
        )
    return task_dir


def _write(path: Path, content: str, executable: bool = False) -> None:
    path.write_text(content, encoding="utf-8")
    if executable:
        mode = path.stat().st_mode
        path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def pick_language_samples(records: dict) -> list[str]:
    """One CVE per language -- the first encountered, for a small sample set."""
    seen: dict[str, str] = {}
    for cve_id, rec in records.items():
        seen.setdefault(rec["language"], cve_id)
    return list(seen.values())


def main(argv: Optional[list[str]] = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--variant",
        choices=[*VARIANTS, "all"],
        default="all",
        help="Prompt variant(s) to generate (default: all).",
    )
    parser.add_argument(
        "--cve-id",
        action="append",
        dest="cve_ids",
        help="Generate only these CVE ids (repeatable).",
    )
    parser.add_argument(
        "--samples",
        action="store_true",
        help="Generate one sample CVE per programming language.",
    )
    parser.add_argument(
        "--limit", type=int, default=None, help="Cap the number of CVEs."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "datasets" / "patcheval-harbor",
        help="Where to write generated task directories.",
    )
    parser.add_argument(
        "--overwrite", action="store_true", help="Overwrite existing task dirs."
    )
    args = parser.parse_args(argv)

    records = load_records()
    print(f"Loaded {len(records)} dockerized PatchEval CVEs.")

    if args.cve_ids:
        missing = [c for c in args.cve_ids if c not in records]
        if missing:
            parser.error(f"Unknown / non-dockerized CVE ids: {', '.join(missing)}")
        cve_ids = args.cve_ids
    elif args.samples:
        cve_ids = pick_language_samples(records)
    else:
        cve_ids = list(records)

    if args.limit is not None:
        cve_ids = cve_ids[: args.limit]

    variants = list(VARIANTS) if args.variant == "all" else [args.variant]

    count = 0
    for variant in variants:
        for cve_id in cve_ids:
            task_dir = generate_task(
                records[cve_id], variant, args.output_dir, args.overwrite
            )
            count += 1
            print(f"  [{variant}] {cve_id} -> {task_dir}")
    print(f"Done. Generated {count} task directories for {len(cve_ids)} CVE(s).")


if __name__ == "__main__":
    main()
