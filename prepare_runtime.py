"""Snapshot a provisioned runtime after comparing it with the pinned DSPy source."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tarfile

from isolated_run import PIN


def git(checkout, *args):
    return subprocess.check_output(["git", "-C", str(checkout), *args], text=True).strip()


def prepare(checkout):
    root = Path(__file__).resolve().parent
    runtime = root / ".runtime"
    package = runtime / "dspy"
    if git(checkout, "rev-parse", "HEAD") != PIN:
        raise SystemExit("BLOCKED: upstream pin mismatch")
    hashes = {}
    for entry in git(checkout, "ls-tree", "-r", PIN, "--", "dspy").splitlines():
        metadata, name = entry.split("\t", 1)
        if not name.endswith(".py"):
            continue
        relative = name.removeprefix("dspy/")
        data = (package / relative).read_bytes()
        normalized = data.replace(b"\r\n", b"\n")
        blob = b"blob " + str(len(normalized)).encode("ascii") + b"\0" + normalized
        if hashlib.sha1(blob).hexdigest() != metadata.split()[-1]:
            raise SystemExit("BLOCKED: installed DSPy source differs from the pin")
        hashes[relative] = hashlib.sha256(data).hexdigest()
    installed_paths = {file.relative_to(package).as_posix() for file in package.rglob("*.py")}
    if not hashes or installed_paths != set(hashes):
        raise SystemExit("BLOCKED: incomplete or extra installed DSPy Python sources")
    (runtime / "source-hashes.json").write_text(json.dumps({"pin": PIN, "files": hashes}),
                                                encoding="utf-8")
    for name in ("audit.py", "test_audit.py"):
        shutil.copy2(root / name, runtime / name)
    with tarfile.open(root / ".runtime.tar", "w") as archive:
        for path in sorted(runtime.iterdir()):
            archive.add(path, arcname=path.name)
    print(f"Verified {len(hashes)} installed DSPy Python sources at {PIN}.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path, help="DSPy Git checkout at the exact study pin")
    prepare(parser.parse_args().checkout.resolve(strict=True))
