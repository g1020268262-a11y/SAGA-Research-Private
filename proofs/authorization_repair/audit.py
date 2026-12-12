"""Read-only acceptance audit. With --save, write two new review files once."""
import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
E = HERE / "evidence"
P = HERE.parent
PREVIOUS = {
    "acp": P / "acp_tamarin/evidence/20261124T111257499246Z/summary.json",
    "otk": P / "otk_transfer/implementation/merge-validation-20261208-round2-f4b039b-formal/summary.json"
}


def read(p):
    return json.loads(p.read_bytes())


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def tamarin(group, directory, table):
    root = E / directory
    historical = read(PREVIOUS[group])["cases"]
    cases = read(root/"summary.json")[group]
    assert len(cases) == 8 and set(historical) <= cases.keys()
    counts = Counter()
    per_case = {}
    for name, record in cases.items():
        case = root/group/name
        original = historical.get(name, {}).get("results", {})
        assert record == read(case/"results.json") and record["complete"]
        assert record["sha256"] == digest(HERE/record["model"])
        for stage in ("parse", "prove"):
            cmd = read(case/f"{stage}.command.json")
            assert cmd["exit_code"] == 0 and not cmd["timeout"]
            assert "--quit-on-warning" in cmd["argv"]
            assert record["model"] in cmd["argv"]
            assert not re.search(r"warning|timeout|error", (case/f"{stage}.stderr.txt").read_text(), re.I)
        decl = re.findall(r"^lemma\s+(\w+):\s*(all-traces|exists-trace)",
                          (case/"parse.stdout.txt").read_text(), re.M)
        text = (case/"prove.stdout.txt").read_text()
        result = re.findall(r"^\s*(\w+) \((all-traces|exists-trace)\): (verified|falsified)\b", text, re.M)
        assert sorted(decl) == sorted((n, t) for n, t, v in result)
        assert len(decl) == len(record["results"]) and original.keys() <= record["results"].keys()
        proof = (case/"proof.spthy").read_text(encoding="utf8")
        assert "All wellformedness checks were successful" in proof
        assert not re.search(r"\bsorry\b|analysis incomplete", proof + text)
        assert sorted(re.findall(r"^lemma (\w+):", proof, re.M)) == sorted(n for n,t in decl)
        graphs = read(case/"traces.json")["graphs"]
        dot = (case/"traces.dot").read_text(encoding="utf8")
        witnesses = [n for n,t,v in result if t=="exists-trace" and v=="verified"]
        assert len(graphs) == len(witnesses) == len(re.findall("^digraph ", dot, re.M))
        for witness in witnesses:
            assert any("_"+witness+"-" in g["jgLabel"] and g["jgLabel"] in dot for g in graphs)
        for n,t,v in result:
            old = original.get(n)
            assert record["results"][n] == {"kind":t, "outcome":v}
            if old:
                assert old["type"] == t
                counts["paired"] += 1
                counts["changed"] += int(old["actual"] != v)
            counts[t+"_"+v] += 1
            assert t != "all-traces" or v == "verified"
            table.append([group, name, n, t, old["actual"] if old else "-", v])
        if group == "acp":
            m = record["matcher"]
            assert m["observed"] == m["expected"]
            assert "evaluation_reachable" in witnesses
            assert ("chat_accept_reachable" in witnesses) == (m["expected"] > 0)
            assert ("provider_rejection_reachable" in witnesses) == (m["expected"] <= 0)
            assert "denied_chat_reachable" not in witnesses
        else:
            assert ("normal_B_completes" in witnesses) == ("ACT_ZERO_QUOTA" not in record["flags"])
            assert ("normal_C_completes" in witnesses) == (name in ("scenario_A_budget1", "control_no_forward_budget1"))
            assert not {"transfer_after_C_exhaustion_completes","zero_budget_C_first_request_without_issue"} & set(witnesses)
            if name == "scenario_A_budget1":
                assert "rejection_preserves_legitimate_use" in witnesses
            if "ACT_ZERO_QUOTA" in record["flags"]:
                assert "zero_ACT_quota_B_rejected" in witnesses
        per_case[name] = dict(queries=len(result), witnesses=witnesses)
    assert counts["paired"] == {"acp":64,"otk":121}[group]
    return dict(totals=dict(counts), cases=per_case)


def tlc():
    root = E/"tlc-final"
    for file, metadata in read(root/"redactions.json").items():
        assert digest(root/file) == metadata["derived_sha256"]
    data = read(root/"summary.json")
    assert digest(HERE/"act/SagaQuotaRepair.tla") == data["model_sha256"]
    results = {}
    for name, info in data["cases"].items():
        cfg = HERE/"act/configs"/(name+".cfg")
        assert digest(cfg) == info["config_sha256"]
        log = (root/(name+".stdout.txt")).read_text()
        found = re.findall(r"Invariant (\w+) is violated", log)
        assert found == info["observed_violations"] and info["matched"] and not info["timeout"]
        assert not {"ReceiverQuotaSafety","BackendQuotaSafety","ExactReceiverAccounting"} & set(found)
        if found:
            assert found == [info["expected_violation"]] and info["exit_code"] == 12
            assert "State 2:" in log
        else:
            assert info["exit_code"] == 0 and "No error has been found." in log and "0 states left on queue" in log
        results[name] = found or ["complete"]
    assert len(results) == 12 and results["concurrent_race"] == ["complete"]
    return results


def e4():
    root = E/"e4"
    summary = read(root/"summary.json")
    assert summary["unchanged"] and len(summary["trials"]) == 18
    rows = {}
    for trial in summary["trials"]:
        n, r, mode = (trial[k] for k in ("connections","repeat","mode"))
        p = root/f"n{n}-{r}-{mode}"
        assert trial == read(p/"result.json")
        assert not trial["errors"] and trial["live_workers"] == 0 and trial["workers_completed"] == n
        events = [json.loads(s) for s in (p/"events.jsonl").read_text().splitlines()]
        assert events[0]["calls"] == 49 and events[0]["remaining"] == 1
        entered = [e["seq"] for e in events if e["stage"]=="admission_entry"]
        returns = [e for e in events if e["stage"]=="admission_return"]
        assert len(entered) == len(returns) == (n if mode=="parallel" else 1)
        assert max(entered) < min(e["seq"] for e in returns)
        assert sum(e["admitted"] for e in returns) == sum(e.get("responses",0) for e in events) == 1
        assert len({e["worker"] for e in events if e["stage"]=="completed"}) == n
        assert trial["initial"] == trial["backend_calls"] == events[0]["calls"] + 1 and trial["final"]==0
        assert (p/"native.stderr.txt").stat().st_size == 0
        log = (p/"native.stdout.txt").read_text()
        assert log.count("Sent: 'continue'") == trial["backend_calls"]
        assert log.count("Error receiving data: Expecting value:") == 3
        assert log.count("Token is invalid. Ending") == n-1
        rows[p.name] = trial["backend_calls"]
    assert set(rows)=={f"n{n}-{r}-{m}" for n in (2,4,8) for r in (1,2,3) for m in ("parallel","serial")}
    return rows


def main():
    if not __debug__:
        raise RuntimeError("Use Python without optimization")
    ap = argparse.ArgumentParser()
    ap.add_argument("--save", action="store_true")
    args = ap.parse_args()
    table = [["component","case","lemma","kind","historical","repair"]]
    native = read(E/"native/summary.json")
    assert native["planned"] == native["tests_run"] == 19
    assert not any(native[k] for k in ("errors","skipped","failures"))
    assert (E/"native/unittest.txt").read_text().count(" ... ok") == native["tests_run"]
    assert all(row[2] for row in native["observations"]["http"])
    data = dict(acp=tamarin("acp","acp",table), otk=tamarin("otk","otk-v2",table),
                tlc=tlc(), e4=e4(), native_passes=native["tests_run"])
    for group in ("acp","otk"):
        print(group, data[group]["totals"])
    print("TLC",len(data["tlc"]), "E4",len(data["e4"]), "native",data["native_passes"])
    for filename, text in (("audit.json",json.dumps(data,indent=2)+"\n"),
                           ("comparison.tsv","".join("\t".join(row)+"\n" for row in table))):
        path = E/filename
        if args.save:
            with path.open("xb") as f:
                f.write(text.encode())
        else:
            assert path.read_bytes() == text.encode()


if __name__ == "__main__":
    main()
