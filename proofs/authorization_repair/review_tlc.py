"""Create a shareable derivative without local TLA+ parser path prefixes."""
import hashlib
import json
import re
import sys
from pathlib import Path

src, dst = map(Path, sys.argv[1:])
dst.mkdir(parents=True, exist_ok=False)
records = {}
for p in sorted(src.iterdir()):
    raw = p.read_bytes()
    clean, changes = re.subn(rb"(?m)^(Parsing file )(?:[A-Za-z]:)?[\\/][^\r\n]*[\\/]", rb"\1", raw)
    (dst/p.name).write_bytes(clean)
    records[p.name] = dict(original_sha256=hashlib.sha256(raw).hexdigest(),
                           derived_sha256=hashlib.sha256(clean).hexdigest(),
                           parser_path_prefixes_removed=changes)
(dst/"redactions.json").write_bytes((json.dumps(records, indent=2)+"\n").encode())
