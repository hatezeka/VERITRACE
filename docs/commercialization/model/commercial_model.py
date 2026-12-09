#!/usr/bin/env python3
"""VERITRACE E02 commercialization model (deterministic, standard library only).

Reads E02_MARKET_ASSUMPTIONS.json and writes:
  - E02_MODEL_RESULTS.json  (machine-readable results)
  - E02_MODEL_RESULTS.md    (human-readable tables)

The model computes cost-to-serve, cost-based price floors, hypothesis prices,
break-even customer counts and a one-at-a-time sensitivity analysis. It does not
forecast revenue and it does not treat any hypothesis as evidence.

Usage:
  python3 -I commercial_model.py ASSUMPTIONS_JSON OUT_DIR
"""
import json
import sys
from pathlib import Path

SCENARIOS = ("low", "base", "high")


def load(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    params = {p["id"]: p for p in data["parameters"]}
    return data, params


def values(params, pick="base", override=None):
    v = {k: p[pick] for k, p in params.items()}
    if override:
        v.update(override)
    return v


PRICE_SIDE = ("A-MARGIN-01", "H-PRICE-MULT")


def compute(v, base_v=None):
    """Costs use v. The list price is set once from the base-case cost floor,
    using the price-side parameters (margin, multiple) of v. Cost changes
    therefore change contribution, not the list price."""
    if base_v is None:
        base_v = v
    day_rate = v["A-COST-01"] / v["A-COST-02"]
    hour_rate = day_rate / v["A-COST-03"]
    pilot_cost = v["A-EFF-01"] * day_rate
    onboarding_annual = v["A-EFF-02"] * day_rate / v["A-EFF-03"]
    support_annual = v["A-SUP-01"] * 12 * hour_rate
    registry_annual = v["A-INF-02"] * 12
    hosting_annual = v["A-INF-01"] * 12

    cts_self = onboarding_annual + support_annual + registry_annual
    cts_managed = cts_self + hosting_annual
    tenant_cts = v["A-MSSP-TENANT-SUP"] * 12 * hour_rate + registry_annual

    margin = v["A-MARGIN-01"]
    floor_self = cts_self / (1 - margin)
    floor_managed = cts_managed / (1 - margin)
    floor_tenant = tenant_cts / (1 - margin)

    if base_v is not v:
        ref = dict(base_v)
        for k in PRICE_SIDE:
            ref[k] = v[k]
        ref_floor = compute(ref)["price_floor_annual"]
        list_self, list_managed, list_tenant = ref_floor["self_hosted"], ref_floor["managed"], ref_floor["mssp_client_tenant"]
    else:
        list_self, list_managed, list_tenant = floor_self, floor_managed, floor_tenant

    mult = v["H-PRICE-MULT"]
    price_self = list_self * mult
    price_managed = list_managed * mult
    price_tenant = list_tenant * mult

    fixed = v["A-FIX-01"] * v["A-COST-01"] * 12 + v["A-FIX-02"]

    def breakeven(price, cost):
        contribution = price - cost
        if contribution <= 0:
            return None
        return fixed / contribution

    mssp_account_price = price_self + v["H-MSSP-TENANTS"] * price_tenant
    mssp_account_cost = cts_self + v["H-MSSP-TENANTS"] * tenant_cts

    frame = v["A-POP-01"] + v["A-POP-02"]
    regulated_paid = frame * v["H-QUAL-01"] * v["H-CONV-01"]
    mssp_paid = v["H-MSSP-01"] * v["H-CONV-01"]

    return {
        "rates": {"day_rate": day_rate, "hour_rate": hour_rate},
        "pilot_cost_per_pilot": pilot_cost,
        "cost_to_serve_annual": {
            "self_hosted": cts_self,
            "managed": cts_managed,
            "mssp_client_tenant": tenant_cts,
            "components": {
                "onboarding_amortized": onboarding_annual,
                "support": support_annual,
                "registry_chain": registry_annual,
                "managed_hosting": hosting_annual,
            },
        },
        "price_floor_annual": {
            "self_hosted": floor_self,
            "managed": floor_managed,
            "mssp_client_tenant": floor_tenant,
        },
        "hypothesis_price_annual": {
            "self_hosted": price_self,
            "managed": price_managed,
            "mssp_client_tenant": price_tenant,
            "mssp_account_total": mssp_account_price,
        },
        "fixed_cost_annual": fixed,
        "breakeven_customers": {
            "self_hosted_only": breakeven(price_self, cts_self),
            "managed_only": breakeven(price_managed, cts_managed),
            "mssp_accounts_only": breakeven(mssp_account_price, mssp_account_cost),
        },
        "illustrative_reachable_paid_customers_year1": {
            "regulated_frame_size_E": frame,
            "regulated_paid_H": regulated_paid,
            "mssp_paid_H": mssp_paid,
            "total_H": regulated_paid + mssp_paid,
        },
    }


def sensitivity(params):
    base_v = values(params)
    base = compute(base_v)["breakeven_customers"]["self_hosted_only"]
    run = lambda ov: compute(values(params, override=ov), base_v)
    rows = []
    for pid, p in params.items():
        if p["low"] == p["high"]:
            continue
        lo = run({pid: p["low"]})["breakeven_customers"]["self_hosted_only"]
        hi = run({pid: p["high"]})["breakeven_customers"]["self_hosted_only"]
        if lo == base and hi == base:
            continue
        spread = abs((hi if hi is not None else float("inf")) - (lo if lo is not None else float("inf")))
        rows.append({"parameter": pid, "label": p["label"], "low_value": p["low"], "high_value": p["high"],
                     "breakeven_at_low": lo, "breakeven_at_high": hi, "spread": spread})
    rows.sort(key=lambda r: (-r["spread"] if r["spread"] != float("inf") else float("-inf"), r["parameter"]))
    return base, rows


def rnd(x, n=0):
    if x is None:
        return None
    if isinstance(x, dict):
        return {k: rnd(v, n) for k, v in x.items()}
    return round(x, n) if n else int(round(x))


def main(argv):
    if len(argv) != 3:
        print(__doc__)
        return 2
    data, params = load(argv[1])
    out = Path(argv[2])
    out.mkdir(parents=True, exist_ok=True)

    scen = {}
    base_values = values(params)
    for s in SCENARIOS:
        r = compute(values(params, s), base_values)
        scen[s] = r
    base_be, sens = sensitivity(params)

    results = {
        "schema": "veritrace.e02.model-results/v1",
        "inputs_file": Path(argv[1]).name,
        "nature": "HYPOTHETICAL. Cost-based floors and break-even counts. Not a forecast. No input is customer evidence.",
        "scenario_definition": "Each scenario sets every parameter to its low, base or high value simultaneously. 'low' is not 'pessimistic': for cost inputs low is cheaper, for price and conversion low is worse. The list price is fixed from the base-case cost floor and only the price-side parameters (target margin, price multiple) move it.",
        "scenarios": {s: json.loads(json.dumps(scen[s], default=float)) for s in SCENARIOS},
        "sensitivity_self_hosted_breakeven": {"base": base_be, "one_at_a_time": sens},
    }
    (out / "E02_MODEL_RESULTS.json").write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    b = scen["base"]
    lines = [
        "# E02 model results (generated)",
        "",
        "Generated by `model/commercial_model.py` from `E02_MARKET_ASSUMPTIONS.json`. **Hypothetical: cost floors and break-even only. Not a forecast. No input is customer evidence.**",
        "",
        "## Base case",
        "",
        "| Quantity | EUR / year unless stated |",
        "|---|---:|",
        f"| Engineer day rate (EUR/day) | {rnd(b['rates']['day_rate'])} |",
        f"| Cost of one 90-day pilot (EUR) | {rnd(b['pilot_cost_per_pilot'])} |",
        f"| Cost to serve, self-hosted customer | {rnd(b['cost_to_serve_annual']['self_hosted'])} |",
        f"| Cost to serve, managed customer | {rnd(b['cost_to_serve_annual']['managed'])} |",
        f"| Cost to serve, one MSSP client tenant | {rnd(b['cost_to_serve_annual']['mssp_client_tenant'])} |",
        f"| Price floor at target margin, self-hosted | {rnd(b['price_floor_annual']['self_hosted'])} |",
        f"| Price floor at target margin, managed | {rnd(b['price_floor_annual']['managed'])} |",
        f"| Hypothesis list price, self-hosted (base floor x H-PRICE-MULT) | {rnd(b['hypothesis_price_annual']['self_hosted'])} |",
        f"| Hypothesis price, managed | {rnd(b['hypothesis_price_annual']['managed'])} |",
        f"| Hypothesis price, MSSP account incl. client tenants | {rnd(b['hypothesis_price_annual']['mssp_account_total'])} |",
        f"| Fixed annual cost (team + assurance) | {rnd(b['fixed_cost_annual'])} |",
        f"| Break-even customers, self-hosted only | {rnd(b['breakeven_customers']['self_hosted_only'], 1)} |",
        f"| Break-even customers, managed only | {rnd(b['breakeven_customers']['managed_only'], 1)} |",
        f"| Break-even accounts, MSSP only | {rnd(b['breakeven_customers']['mssp_accounts_only'], 1)} |",
        f"| Evidenced regulated frame in Kosovo (banks + insurers) | {b['illustrative_reachable_paid_customers_year1']['regulated_frame_size_E']} organizations |",
        f"| Illustrative paid customers in year 1 (all hypotheses) | {rnd(b['illustrative_reachable_paid_customers_year1']['total_H'], 2)} |",
        "",
        "## Scenarios (all parameters at low / base / high)",
        "",
        "| Quantity | low | base | high |",
        "|---|---:|---:|---:|",
    ]
    def row(name, getter, n=0):
        vals = [rnd(getter(scen[s]), n) for s in SCENARIOS]
        lines.append(f"| {name} | " + " | ".join("n/a" if x is None else str(x) for x in vals) + " |")
    row("Pilot cost", lambda r: r["pilot_cost_per_pilot"])
    row("Cost to serve, self-hosted", lambda r: r["cost_to_serve_annual"]["self_hosted"])
    row("Hypothesis price, self-hosted", lambda r: r["hypothesis_price_annual"]["self_hosted"])
    row("Fixed annual cost", lambda r: r["fixed_cost_annual"])
    row("Break-even customers, self-hosted", lambda r: r["breakeven_customers"]["self_hosted_only"], 1)
    row("Break-even accounts, MSSP", lambda r: r["breakeven_customers"]["mssp_accounts_only"], 1)
    row("Illustrative paid customers year 1", lambda r: r["illustrative_reachable_paid_customers_year1"]["total_H"], 2)
    lines += [
        "",
        f"## One-at-a-time sensitivity of self-hosted break-even (base {rnd(base_be, 1)} customers)",
        "",
        "| Parameter | Label | Low value | High value | Break-even at low | Break-even at high |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for r in sens:
        lo = "no contribution" if r["breakeven_at_low"] is None else rnd(r["breakeven_at_low"], 1)
        hi = "no contribution" if r["breakeven_at_high"] is None else rnd(r["breakeven_at_high"], 1)
        lines.append(f"| {r['parameter']} | {r['label']} | {r['low_value']} | {r['high_value']} | {lo} | {hi} |")
    lines += [
        "",
        "## Reading rule",
        "",
        "A break-even count above the illustrative year-1 customer count means the evidenced Kosovo regulated frame alone cannot fund the assumed team. That is a planning signal about scope and channel, not a prediction.",
        "",
    ]
    (out / "E02_MODEL_RESULTS.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"base_breakeven_self_hosted": rnd(base_be, 1),
                      "illustrative_paid_year1": rnd(b["illustrative_reachable_paid_customers_year1"]["total_H"], 2)}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
