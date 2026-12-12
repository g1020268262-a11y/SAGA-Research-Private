"""Run the isolated regression suite once in a fresh Python process."""
import argparse
import contextlib
import hashlib
import importlib.metadata
import io
import json
import os
import platform
import ssl
import sys
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mongod", type=Path, required=True)
    ap.add_argument("output", type=Path)
    args = ap.parse_args()
    mongod = args.mongod.resolve(strict=True)
    os.environ["SAGA_TEST_MONGOD"] = str(mongod)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    packages = ["Flask", "Flask-Bcrypt", "Flask-JWT-Extended", "Flask-PyMongo",
                "cryptography", "requests", "PyYAML", "simple-parsing", "pymongo", "werkzeug"]
    suite = unittest.defaultTestLoader.discover(str(HERE))
    import test_native
    import saga
    if Path(saga.__file__).resolve().parent != ROOT / "saga":
        raise RuntimeError("Wrong production checkout")
    log = io.StringIO()
    record = dict(started=datetime.now(timezone.utc).isoformat(),
                  python=platform.python_version(), ssl=ssl.OPENSSL_VERSION,
                  mongod_sha256=hashlib.sha256(mongod.read_bytes()).hexdigest(),
                  packages={p: importlib.metadata.version(p) for p in packages},
                  planned=suite.countTestCases())
    start = time.monotonic()
    # Native debugging includes secret material. Keep structured test
    # observations and the unittest transcript, never application stdout.
    with open(os.devnull, "w") as sink, contextlib.redirect_stdout(sink):
        result = unittest.TextTestRunner(stream=log, verbosity=2).run(suite)
    record.update(tests_run=result.testsRun, failures=len(result.failures),
                  errors=len(result.errors), skipped=len(result.skipped),
                  elapsed_s=round(time.monotonic()-start, 3),
                  observations=test_native.OBSERVATIONS,
                  finished=datetime.now(timezone.utc).isoformat())
    (out/"summary.json").write_bytes((json.dumps(record, indent=2)+"\n").encode())
    print(log.getvalue())
    if result.wasSuccessful():
        (out/"unittest.txt").write_bytes(log.getvalue().encode())
    return int(not result.wasSuccessful() or bool(result.skipped)
               or record["planned"] != result.testsRun)


if __name__ == "__main__":
    raise SystemExit(main())
