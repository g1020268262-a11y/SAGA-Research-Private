"""Generate finite Tamarin scans with fresh production matcher observations."""
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT))
from saga.common import contact_policy as policy

AID = re.compile(r"[a-z0-9._+-]+@[a-z0-9.-]+:[a-z0-9._+-]+")
DATA = json.loads((HERE / "cases.json").read_text())


def matching_rules(aid, rules):
    """Independent oracle for this finite fragment, adapted from acp_tamarin."""
    if not AID.fullmatch(aid):
        raise ValueError(aid)
    for rule in rules:
        p, budget = rule["pattern"], rule["budget"]
        if type(budget) is not int or budget < -1:
            raise ValueError(budget)
        if p == "*":
            yield 0, budget
        elif AID.fullmatch(p):
            uid, name = p.split(":")
            if aid == p:
                yield 4 * len(uid) + 8 * len(name), budget
        elif p.endswith(":*") and AID.fullmatch(p[:-1] + "x"):
            if aid.split(":")[0] == p[:-2]:
                yield 4 * len(p[:-2]) + 2, budget
        else:
            raise ValueError(p)


def b(value):
    return "'bneg1'" if value == -1 else f"'b{value}'"


def rank(value):
    return "'rinit'" if value == -1 else f"'r{value}'"


def decision(value):
    return "'allow'" if value > 0 else "'deny'"


def generate(name, rules):
    aid = DATA["aid"]
    pairs = list(matching_rules(aid, rules))
    expected = max(pairs, key=lambda item: item[0], default=(-1, -1))[1]
    observed = policy.match(rules, aid)
    term = "'end'"
    for score, budget in reversed(pairs):
        term = f"<<{rank(score)},{b(budget)}>,{term}>"
    ranks = sorted({-1, 0, 70, *(r for r, _ in pairs)})
    facts = [f"!{'Higher' if r > s else 'NotHigher'}({rank(r)},{rank(s)})"
             for r in ranks if r >= 0 for s in ranks]
    for value in sorted({-1, 0, 10, *(v for _, v in pairs)}):
        facts.append(f"!Decision({b(value)},{decision(value)})")
        facts.append(f"!{'ReceiverAllows' if value >= 0 else 'ReceiverDenies'}({b(value)})")
        if value > 0:
            facts.append(f"!Debit({b(value)},{b(value - 1)})")
    scans = []
    for i, (score, value) in enumerate(pairs):
        r, v = rank(score), b(value)
        for mode, guard, update, action in (
            ("Spec_Select_Better", "!SpecMode(stage), !Higher", f"{r},{v}", "SelectRule"),
            ("Impl_Select_Better", "!ImplMode(stage), !Higher", f"{r},{v}", "SelectRule"),
            ("Skip_Rule", "!NotHigher", "best,current", "SkipRule"),
        ):
            scans.append(f"""rule {mode}_{i}:
  [ Scan{i}(sid,stage,best,current), {guard}({r},best) ]
  --[ {action}(sid,stage,{r},{v}) ]->
  [ Scan{i+1}(sid,stage,{update}) ]""")
    model = (HERE / "template.spthy").read_text()
    values = dict(THEORY="Saga_ACP_Repair_" + name, RULES=term,
                  FACTS=",\n    ".join(facts), SCAN_RULES="\n\n".join(scans),
                  SCAN_END=f"Scan{len(pairs)}", SPEC=b(expected),
                  SPEC_DEC=decision(expected), OBS=b(observed))
    for key, value in values.items():
        model = model.replace("@" + key + "@", value)
    if re.search(r"@[A-Z_]+@", model):
        raise ValueError("Incomplete template")
    return model, dict(expected=expected, observed=observed, matching=pairs)


if __name__ == "__main__":
    for name, rules in DATA["cases"].items():
        model, result = generate(name, rules)
        print(name, result)
        (HERE / (name + ".spthy")).write_bytes(model.encode())
