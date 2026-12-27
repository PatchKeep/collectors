"""Create a tiny, test-only file proxy for the Go module and binary fixtures."""

import json
from pathlib import Path
import sys
from zipfile import ZipFile

module, version = "github.com/lab-example/widget", "v1.2.3"
directory = Path(sys.argv[1]) / module / "@v"
directory.mkdir(parents=True, exist_ok=True)
mod = f"module {module}\n\ngo 1.22\n"
info = {"Version": version, "Time": "2024-01-01T00:00:00Z"}
(directory / f"{version}.info").write_text(json.dumps(info))
(directory / f"{version}.mod").write_bytes(mod.encode())
with ZipFile(directory / f"{version}.zip", "w") as archive:
    archive.writestr(f"{module}@{version}/go.mod", mod)
    archive.writestr(f"{module}@{version}/widget.go", "package widget\n")
