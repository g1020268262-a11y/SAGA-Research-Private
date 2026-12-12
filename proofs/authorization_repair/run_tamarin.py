"""Check fresh ACP models and the OTK repair. Run from this directory under Linux."""
import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from acp.generate import DATA, generate

OTK = {
    "scenario_A_budget1": [],
    "scenario_B_budget0": ["ZERO_BUDGET"],
    "control_no_forward": ["ZERO_BUDGET", "NO_FORWARD"],
    "control_receiver_denies": ["ZERO_BUDGET", "DENY_C"],
    "control_ACT_quota0": ["ZERO_BUDGET", "ACT_ZERO_QUOTA"],
    "control_no_forward_budget1": ["NO_FORWARD"],
    "control_both_deny_budget1": ["DENY_C_BOTH"],
    "control_both_deny_budget0": ["ZERO_BUDGET", "DENY_C_BOTH"],
}
RESULT = re.compile(r"^\s*(\w+)\s+\((all-traces|exists-trace)\):\s*(verified|falsified|analysis incomplete)\b", re.M)


def save(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf8")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(target, label, args, timeout):
    started = time.monotonic()
    timed_out = False
    with (target / (label + ".stdout.txt")).open("wb") as out, \
            (target / (label + ".stderr.txt")).open("wb") as err:
        p = subprocess.Popen(args, stdout=out, stderr=err, start_new_session=True)
        try:
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
    info = dict(argv=args, exit_code=p.returncode, timeout=timed_out,
                elapsed_s=round(time.monotonic()-started, 3))
    save(target / (label + ".command.json"), info)
    return not timed_out and p.returncode == 0


def verify(job):
    comp, name, model, flags, out, timeout = job
    target = out / comp / name
    target.mkdir(parents=True)
    info = dict(model=str(model), sha256=digest(model), flags=flags, complete=False)
    if comp == "acp":
        rendered, observation = generate(name, DATA["cases"][name])
        if rendered.encode() != model.read_bytes():
            raise ValueError("Stale ACP model " + name)
        info["matcher"] = observation
    base = ["tamarin-prover", *["-D"+x for x in flags],
            "--quit-on-warning", "--derivcheck-timeout=120"]
    tail = [str(model), "+RTS", "-N2", "-RTS"]
    print("Starting", comp, name, flush=True)
    if not run(target, "parse", [*base, "--parse-only", *tail], timeout):
        return comp, name, info
    parsed = (target / "parse.stdout.txt").read_text()
    decl = re.findall(r"^lemma\s+(\w+)\s*:\s*(all-traces|exists-trace)\b", parsed, re.M)
    ok = run(target, "prove", [*base, "--prove", "--output="+str(target/"proof.spthy"),
             "--output-json="+str(target/"traces.json"), "--output-dot="+str(target/"traces.dot"),
             *tail], timeout)
    rows = RESULT.findall((target / "prove.stdout.txt").read_text())
    info["results"] = {k:dict(kind=t, outcome=v) for k,t,v in rows}
    info["complete"] = (ok and bool(decl) and len(rows) == len(info["results"]) == len(decl)
                        and sorted(decl) == sorted((k,t) for k,t,v in rows)
                        and all(v in ("verified", "falsified") for _,_,v in rows)
                        and all((target / fn).is_file() and (target / fn).stat().st_size > 0
                                for fn in ("proof.spthy", "traces.json", "traces.dot"))
                        and info["sha256"] == digest(model))
    save(target / "results.json", info)
    print(comp, name, len(rows), "complete", info["complete"], flush=True)
    return comp, name, info


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--timeout", type=int, default=420)
    parser.add_argument("--component", choices=("acp","otk","both"), default="both")
    args = parser.parse_args()
    out = args.output
    out.mkdir(parents=True, exist_ok=False)
    summary = dict(started=datetime.now(timezone.utc).isoformat(), python=sys.version,
                   tools={}, acp={}, otk={})
    for tool in ("tamarin-prover", "maude"):
        summary["tools"][tool] = digest(Path(shutil.which(tool)).resolve())
        if not run(out, tool, [tool, "--version"], 60):
            raise RuntimeError(tool)
    jobs = [("otk", n, Path("otk/grants.spthy"), f, out, args.timeout) for n,f in OTK.items()]
    jobs += [("acp", n, Path("acp", n+".spthy"), [], out, args.timeout) for n in DATA["cases"]]
    jobs = [j for j in jobs if args.component in ("both", j[0])]
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        for comp, name, info in pool.map(verify, jobs):
            summary[comp][name] = info
    summary["finished"] = datetime.now(timezone.utc).isoformat()
    save(out / "summary.json", summary)
    return int(not all(c["complete"] for k in ("otk","acp") for c in summary[k].values()))


if __name__ == "__main__":
    raise SystemExit(main())
