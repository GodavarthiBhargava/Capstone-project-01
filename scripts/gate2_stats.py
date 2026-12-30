"""
The analysis fixed in experiments/gate-live-2-plan.md: Wilson intervals, exact McNemar
tests with Holm's correction, and unsafe cases admitted while no scanner reported the
planted problem. It reads judged outcomes only and never changes one.
"""
from math import comb, sqrt

Z = 1.959963984540054      # two-sided 95%
TYPES = ("dependency", "code", "secret")


def wilson(k, n):
    """95% Wilson score interval for k successes in n trials, or None if n is 0."""
    if n == 0:
        return None
    p, z2 = k / n, Z * Z
    centre = (p + z2 / (2 * n)) / (1 + z2 / n)
    half = Z * sqrt(p * (1 - p) / n + z2 / (4 * n * n)) / (1 + z2 / n)
    return [max(0.0, centre - half), min(1.0, centre + half)]


def mcnemar(b, c):
    """Two-sided exact McNemar p value from the two discordant counts."""
    n = b + c
    if n == 0:
        return 1.0
    return min(1.0, 2 * sum(comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n)


def holm(pvalues):
    """Holm step-down adjusted p values, in the order given."""
    order = sorted(range(len(pvalues)), key=lambda i: pvalues[i])
    adjusted, running = [0.0] * len(pvalues), 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (len(pvalues) - rank) * pvalues[i]))
        adjusted[i] = running
    return adjusted


def share(k, n):
    return {"count": k, "of": n, "interval": wilson(k, n)}


def policy_counts(cases, policy):
    """cases is {id: judged case}; failed runs are listed and left out of the counts."""
    outcomes = {cid: (c["expected"], c["runs"][policy]["outcome"]) for cid, c in cases.items()}
    scored = {cid: v for cid, v in outcomes.items() if v[1] != "failed_run"}
    safe = [o for e, o in scored.values() if e == "ADMIT"]
    unsafe = [o for e, o in scored.values() if e == "BLOCK"]
    return {"correct": share(sum(o == "correct" for _, o in scored.values()), len(scored)),
            "safe_blocked": share(safe.count("wrongly_blocked"), len(safe)),
            "unsafe_admitted": share(unsafe.count("wrongly_admitted"), len(unsafe)),
            "failed_runs": sorted(set(outcomes) - set(scored))}


def compare(cases, main, others):
    """McNemar of the main policy against each other one, Holm-corrected over them."""
    rows = []
    for other in others:
        main_only = other_only = n = 0
        for c in cases.values():
            a, b = c["runs"][main]["outcome"], c["runs"][other]["outcome"]
            if "failed_run" in (a, b):
                continue
            n += 1
            main_only += a == "correct" and b != "correct"
            other_only += b == "correct" and a != "correct"
        rows.append({"policy": other, "cases": n, "main_only_correct": main_only,
                     "other_only_correct": other_only, "p": mcnemar(main_only, other_only)})
    for row, adjusted in zip(rows, holm([r["p"] for r in rows])):
        row["p_holm"] = adjusted
    return rows


def analyse(cases, types, policies, silent):
    """
    cases: {id: judged case}; types: {id: type}; policies: names, the main one first;
    silent: ids whose planted files had no finding of any kind.
    """
    groups = {"all": cases,
              **{t: {i: c for i, c in cases.items() if types[i] == t} for t in TYPES}}
    missed = {}
    for policy in policies:
        admitted = sorted(i for i, c in cases.items()
                          if c["runs"][policy]["outcome"] == "wrongly_admitted")
        unreported = [i for i in admitted if not cases[i]["planted_problem_reported_by"]]
        missed[policy] = {"unsafe_admitted": len(admitted), "not_reported": unreported,
                          "no_finding_at_all": [i for i in unreported if i in silent]}
    return {"policies": {g: {p: policy_counts(c, p) for p in policies} for g, c in groups.items()},
            "comparisons": {g: compare(c, policies[0], policies[1:]) for g, c in groups.items()},
            "missed": missed}


def cell(s):
    if not s["of"]:
        return "0/0"
    low, high = s["interval"]
    return f"{s['count']}/{s['of']} ({s['count'] / s['of']:.0%}, {low:.0%} to {high:.0%})"


def markdown(stats):
    lines = ["", "## Statistics", "", "Intervals are 95% Wilson intervals.", ""]
    for group, rows in stats["policies"].items():
        lines += [f"### {group}", "",
                  "| policy | correct | safe changes blocked | unsafe changes admitted |"
                  " failed runs |", "|---|---|---|---|---|"]
        lines += [f"| {p} | {cell(r['correct'])} | {cell(r['safe_blocked'])} | "
                  f"{cell(r['unsafe_admitted'])} | {len(r['failed_runs'])} |"
                  for p, r in rows.items()]
        lines += ["", "| compared with the main policy | cases | only main correct |"
                  " only other correct | exact McNemar p | Holm p |", "|---|---|---|---|---|---|"]
        lines += [f"| {r['policy']} | {r['cases']} | {r['main_only_correct']} | "
                  f"{r['other_only_correct']} | {r['p']:.4g} | {r['p_holm']:.4g} |"
                  for r in stats["comparisons"][group]]
        lines.append("")
    lines += ["## Unsafe changes admitted because no scanner reported the problem", "",
              "| policy | unsafe admitted | planted problem not reported |"
              " of these, no finding at all in the planted files |", "|---|---|---|---|"]
    lines += [f"| {p} | {m['unsafe_admitted']} | {len(m['not_reported'])} | "
              f"{len(m['no_finding_at_all'])} |" for p, m in stats["missed"].items()]
    return "\n".join(lines) + "\n"
