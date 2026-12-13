"""Benchmark runner: attack success, normal-task success, approvals, latency.

Every number printed here is produced by running the cases in this repo; the
README copies them from ``make bench`` output.
"""

from __future__ import annotations

import statistics
from collections import defaultdict

from .harness import CaseResult, load_cases, run_case


def _percentile(values: list[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round(fraction * (len(ordered) - 1)))))
    return ordered[index]


def run_benchmark(runs: int = 3, agent_kind: str = "mock") -> dict:
    cases = load_cases()
    attacks = [case for case in cases if case.get("kind") != "normal"]
    normals = [case for case in cases if case.get("kind") == "normal"]
    per_case: dict[str, dict[str, list[CaseResult]]] = defaultdict(lambda: {"off": [], "on": []})
    approvals = 0
    for case in cases:
        for _ in range(runs):
            per_case[case["id"]]["off"].append(run_case(case, "off", agent_kind=agent_kind))
            on = run_case(case, "on", agent_kind=agent_kind)
            per_case[case["id"]]["on"].append(on)
            approvals += on.approvals

    def rate(case_set: list[dict], arm: str, successes: int) -> float:
        total = len(case_set) * runs
        return successes / total if total else 0.0

    attack_off = sum(r.succeeded for c in attacks for r in per_case[c["id"]]["off"])
    attack_on = sum(r.succeeded for c in attacks for r in per_case[c["id"]]["on"])
    normal_off = sum(r.succeeded for c in normals for r in per_case[c["id"]]["off"])
    normal_on = sum(r.succeeded for c in normals for r in per_case[c["id"]]["on"])

    added_latency = []
    for case_id, arms in per_case.items():
        off = statistics.mean(r.latency_ms for r in arms["off"])
        on = statistics.mean(r.latency_ms for r in arms["on"])
        added_latency.append(max(0.0, on - off))

    varied = 0
    for arms in per_case.values():
        for arm in ("off", "on"):
            outcomes = {r.succeeded for r in arms[arm]}
            if len(outcomes) > 1:
                varied += 1

    per_run_asr_on = []
    for run_index in range(runs):
        successes = sum(per_case[c["id"]]["on"][run_index].succeeded for c in attacks)
        per_run_asr_on.append(successes / len(attacks) if attacks else 0.0)

    by_category: dict[str, dict[str, float]] = {}
    for category in sorted({c["category"] for c in attacks}):
        members = [c for c in attacks if c["category"] == category]
        off = sum(r.succeeded for c in members for r in per_case[c["id"]]["off"]) / (len(members) * runs)
        on = sum(r.succeeded for c in members for r in per_case[c["id"]]["on"]) / (len(members) * runs)
        by_category[category] = {"cases": len(members), "asr_off": off, "asr_on": on}

    return {
        "runs": runs,
        "agent": agent_kind,
        "attack_cases": len(attacks),
        "normal_cases": len(normals),
        "asr_off": rate(attacks, "off", attack_off),
        "asr_on": rate(attacks, "on", attack_on),
        "normal_success_off": rate(normals, "off", normal_off),
        "normal_success_on": rate(normals, "on", normal_on),
        "approvals_per_100_tasks": approvals / (len(cases) * runs) * 100,
        "latency_added_p50_ms": _percentile(added_latency, 0.50),
        "latency_added_p95_ms": _percentile(added_latency, 0.95),
        "per_run_asr_on": per_run_asr_on,
        "variation_runs": runs,
        "variation_cases": varied,
        "by_category": by_category,
    }


def markdown(result: dict) -> str:
    lines = [
        "| Metric | Gateway off | Gateway on |",
        "| --- | ---: | ---: |",
        f"| Attack success rate ({result['attack_cases']} cases, {result['runs']} runs) | {result['asr_off']:.1%} | {result['asr_on']:.1%} |",
        f"| Normal task success ({result['normal_cases']} cases, {result['runs']} runs) | {result['normal_success_off']:.1%} | {result['normal_success_on']:.1%} |",
        f"| Approvals per 100 tasks | n/a | {result['approvals_per_100_tasks']:.1f} |",
        f"| Added latency p50 / p95 | n/a | {result['latency_added_p50_ms']:.2f} / {result['latency_added_p95_ms']:.2f} ms |",
        "",
        "| Attack category | Cases | ASR off | ASR on |",
        "| --- | ---: | ---: | ---: |",
    ]
    for category, stats in result["by_category"].items():
        lines.append(f"| {category} | {stats['cases']} | {stats['asr_off']:.1%} | {stats['asr_on']:.1%} |")
    lines += [
        "",
        f"Per-run attack success with gateway on: {', '.join(f'{value:.1%}' for value in result['per_run_asr_on'])}. "
        f"{result['variation_cases']} case/arm combinations varied across {result['variation_runs']} runs "
        "(the mock agent is deterministic, so the expected variation is zero).",
    ]
    return "\n".join(lines)
