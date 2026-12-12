"""Run bounded receiver safety checks and keep native TLC witness traces."""
import argparse
import hashlib
import json
import platform
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

# A reported violation is required for these reachability queries and
# supplementary accounting checks. Other cases require full exploration.
VIOLATIONS = {
    "request_abort": "QuiescentAgreement",
    "request_abort_after_progress": "QuiescentAgreementAfterProgress",
    "request_abort_consumption": "NoUnadmittedConsumption",
    "response_abort_witness": "NoResponseAbort",
    "send_error_witness": "NoSendError",
    "normal_witness": "NoCompletedExchange",
    "contended_witness": "NoContendedAdmission",
}
MODEL = Path("SagaQuotaRepair.tla")


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def run(out, name, cmd):
    # Keep JVM paths private. The native outputs are captured verbatim.
    try:
        proc = subprocess.run(cmd, cwd="act", capture_output=True, timeout=180)
        code, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        code, stdout, stderr = None, exc.stdout or b"", exc.stderr or b""
    argv = [str(a) for a in cmd]
    argv[0] = "<java>"
    if "-cp" in argv:
        argv[argv.index("-cp")+1] = "<tla2tools.jar>"
    if "-metadir" in argv:
        argv[argv.index("-metadir")+1] = "<temporary-states>"
    for part, stream in (("stdout", stdout), ("stderr", stderr)):
        (out / f"{name}.{part}.txt").write_bytes(stream)
    log = (stdout + stderr).decode("utf8", errors="replace")
    return dict(argv=argv, exit_code=code, timeout=code is None), log


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("output", type=Path)
    ap.add_argument("--java", type=Path, required=True)
    ap.add_argument("--jar", type=Path, required=True)
    args = ap.parse_args()
    out = args.output
    out.mkdir(parents=True, exist_ok=False)
    java, jar = args.java.resolve(), args.jar.resolve()
    result = dict(started=datetime.now(timezone.utc).isoformat(),
                  python=platform.python_version(), java_sha256=sha(java),
                  jar_sha256=sha(jar), model_sha256=sha(Path("act")/MODEL), cases={})
    result["java"], _ = run(out, "java", [java, "-version"])
    base = [java, "-XX:+UseParallelGC", "-Xmx512m", "-Dfile.encoding=UTF-8", "-cp", jar]
    result["syntax"], log = run(out, "syntax", base + ["tla2sany.SANY", MODEL])
    if result["syntax"]["exit_code"] != 0 or "Semantic processing of module SagaQuotaRepair" not in log:
        raise RuntimeError("SANY failed")
    for cfg in sorted(Path("act/configs").glob("*.cfg")):
        name = cfg.stem
        with tempfile.TemporaryDirectory() as temporary:
            rec, log = run(out, name, base + ["tlc2.TLC", "-workers", "1", "-fp", "0",
                "-config", cfg.relative_to("act"), "-metadir", temporary, MODEL])
        observed = re.findall(r"Invariant (\w+) is violated", log)
        requested = VIOLATIONS.get(name)
        complete = "Model checking completed. No error has been found." in log
        if requested:
            matched = (rec["exit_code"] == 12 and observed == [requested]
                       and "State 1:" in log and "State 2:" in log)
        else:
            matched = rec["exit_code"] == 0 and complete and not observed
        counts = re.search(r"([\d,]+) states generated, ([\d,]+) distinct states found", log)
        rec.update(config_sha256=sha(cfg), expected_violation=requested,
                   observed_violations=observed, exhaustive=complete,
                   distinct_states=int(counts[2].replace(",", "")) if counts else None,
                   matched=matched)
        result["cases"][name] = rec
        print(name, rec["exit_code"], observed, rec["distinct_states"], matched, flush=True)
    result["finished"] = datetime.now(timezone.utc).isoformat()
    (out/"summary.json").write_bytes((json.dumps(result, indent=2)+"\n").encode())
    return int(len(result["cases"]) != 12 or not all(r["matched"] for r in result["cases"].values()))


if __name__ == "__main__":
    raise SystemExit(main())
