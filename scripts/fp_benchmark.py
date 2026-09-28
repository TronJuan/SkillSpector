# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Measure verdicts on a benign corpus and a malicious corpus with static analysis.

Each directory given with ``--benign`` or ``--malicious`` is one scan target. With
``--each`` the subdirectories that contain a ``SKILL.md`` become the targets instead,
which suits multi-skill packs. Scoring mode follows ``SKILLSPECTOR_SCORING``, and the
scanner under test is whichever ``skillspector`` is importable, so point ``PYTHONPATH``
at another checkout's ``src`` to benchmark a different revision.

    python scripts/fp_benchmark.py --benign-each ./skills-pack --malicious-each ./bad -o out.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path


def _scan(target: str) -> dict[str, object]:
    from skillspector import graph

    try:
        result = graph.invoke(
            {
                "input_path": target,
                "output_format": "json",
                "use_llm": False,
                "llm_requested": False,
                # Matches `skillspector scan`; True treats every executable as concealed (SC9).
                "source_local_only": False,
            }
        )
    except Exception as exc:  # a failed scan is a result, not a crash of the benchmark
        return {"target": target, "error": f"{type(exc).__name__}: {exc}"}
    return {
        "target": target,
        "score": result.get("risk_score"),
        "recommendation": result.get("risk_recommendation"),
        "rules": sorted({f.rule_id for f in result.get("filtered_findings", [])}),
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity,
                "confidence": f.confidence,
                "file": f.file,
                "occurrences": max(1, len(f.occurrences)),
            }
            for f in result.get("filtered_findings", [])
        ],
        "executable": [
            str(c.get("path"))
            for c in result.get("component_metadata", []) or []
            if c.get("executable")
        ],
    }


def _targets(paths: list[str], each: list[str]) -> list[str]:
    targets = [str(Path(p).resolve()) for p in paths]
    for parent in each:
        targets.extend(
            str(child.resolve())
            for child in sorted(Path(parent).iterdir())
            if (child / "SKILL.md").is_file()
        )
    return targets


def _summary(results: list[dict[str, object]]) -> dict[str, object]:
    verdicts = Counter(str(r.get("recommendation", "ERROR")) for r in results)
    total = len(results) or 1
    return {
        "targets": len(results),
        "verdicts": dict(verdicts),
        "do_not_install_rate": round(verdicts["DO_NOT_INSTALL"] / total, 3),
        "flagged_rate": round((verdicts["DO_NOT_INSTALL"] + verdicts["CAUTION"]) / total, 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--benign", nargs="*", default=[])
    parser.add_argument("--benign-each", nargs="*", default=[])
    parser.add_argument("--malicious", nargs="*", default=[])
    parser.add_argument("--malicious-each", nargs="*", default=[])
    parser.add_argument("--workers", type=int, default=os.cpu_count() or 4)
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args()

    groups = {
        "benign": _targets(args.benign, args.benign_each),
        "malicious": _targets(args.malicious, args.malicious_each),
    }
    report: dict[str, object] = {"scoring_mode": os.environ.get("SKILLSPECTOR_SCORING", "legacy")}
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        for name, targets in groups.items():
            results = list(pool.map(_scan, targets))
            report[name] = {"summary": _summary(results), "results": results}
            print(f"{name}: {json.dumps(_summary(results))}", file=sys.stderr)

    text = json.dumps(report, indent=2)
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
