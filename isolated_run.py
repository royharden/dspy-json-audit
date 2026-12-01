"""Linux-only, fail-closed seccomp boundary. No DSPy import before containment."""
import contextlib
import ctypes
import errno
import hashlib
import importlib.metadata
import io
import json
import logging
import os
from pathlib import Path
import socket
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parent
PIN = "c69136b29aca4c00ca6da7667f7b80783188980e"


def contain():
    home = ROOT / ".isolated-home"
    home.mkdir(exist_ok=True)
    # Allowlist environment rather than attempting to enumerate credential names.
    os.environ.clear()
    os.environ.update({
        "PATH": "/usr/bin:/bin", "HOME": str(home), "USERPROFILE": str(home),
        "XDG_CACHE_HOME": str(home / "cache"), "XDG_CONFIG_HOME": str(home / "config"),
        "XDG_DATA_HOME": str(home / "data"), "TMPDIR": str(home),
        "DSPY_CACHEDIR": str(home / "dspy"), "HF_HOME": str(home / "hf"),
        "OTEL_SDK_DISABLED": "true", "OTEL_TRACES_EXPORTER": "none",
        "OTEL_METRICS_EXPORTER": "none", "OTEL_LOGS_EXPORTER": "none",
        "LITELLM_LOCAL_MODEL_COST_MAP": "True", "LITELLM_TELEMETRY": "False",
        "DO_NOT_TRACK": "1", "HF_HUB_OFFLINE": "1", "PYTHONDONTWRITEBYTECODE": "1",
    })
    logging.disable(logging.CRITICAL)
    # Sockets exist only to demonstrate that connect AND bind are kernel-denied.
    outbound = socket.socket()
    listener = socket.socket()
    lib = ctypes.CDLL("libseccomp.so.2", use_errno=True)
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    ctx = lib.seccomp_init(0x7FFF0000)  # SCMP_ACT_ALLOW
    if not ctx:
        raise RuntimeError("containment unavailable")
    try:
        for name in (b"socket", b"socketpair", b"connect", b"bind", b"listen",
                     b"accept", b"accept4", b"sendto", b"sendmsg", b"sendmmsg",
                     b"io_uring_setup"):
            number = lib.seccomp_syscall_resolve_name(name)
            if number < 0 or lib.seccomp_rule_add(ctx, 0x50000 | errno.EPERM, number, 0) != 0:
                raise RuntimeError("containment unavailable")
        if lib.seccomp_load(ctx) != 0:
            raise RuntimeError("containment unavailable")
    finally:
        lib.seccomp_release(ctx)
    for sock, action, address in ((outbound, "connect", ("192.0.2.1", 9)),
                                  (listener, "bind", ("127.0.0.1", 0))):
        try:
            getattr(sock, action)(address)
        except OSError as error:
            if error.errno != errno.EPERM:
                raise RuntimeError("containment probe mismatch") from None
        else:
            raise RuntimeError("containment probe unexpectedly succeeded")
        finally:
            sock.close()


def verify_origin(upstream):
    expected = (ROOT / ".runtime/dspy/__init__.py").resolve()
    revision = subprocess.check_output(
        ["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True).strip()
    if revision != PIN:
        raise RuntimeError("upstream pin mismatch")
    manifest = json.loads((ROOT / ".runtime/source-hashes.json").read_text())
    tracked_paths = subprocess.check_output(
        ["git", "-C", str(upstream), "ls-tree", "-r", "--name-only", PIN, "--", "dspy"],
        text=True,
    ).splitlines()
    expected_paths = {path.removeprefix("dspy/") for path in tracked_paths if path.endswith(".py")}
    installed_paths = {file.relative_to(expected.parent).as_posix()
                       for file in expected.parent.rglob("*.py")}
    if (manifest["pin"] != PIN or not expected_paths
            or set(manifest["files"]) != expected_paths or installed_paths != expected_paths):
        raise RuntimeError("dependency source manifest mismatch")
    for relative, digest in manifest["files"].items():
        target = expected.parent / relative
        if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
            raise RuntimeError("dependency source mismatch")
    (ROOT / "phase.txt").write_text("pinned_sources_verified\n")
    import litellm
    litellm.telemetry = False
    import dspy
    (ROOT / "phase.txt").write_text("dspy_imported\n")
    installed = Path(dspy.__file__).resolve()
    if installed != expected or importlib.metadata.version("dspy") != "3.3.0b1":
        raise RuntimeError("dependency origin mismatch")
    return {"pin": PIN, "version": importlib.metadata.version("dspy"),
            "dspy_file": str(installed), "source_files_verified": len(manifest["files"]),
            "connect": "EPERM", "bind": "EPERM"}


def run():
    contain()
    if sys.argv[1:] == ["probe"]:
        sys.stdout.write('{"connect":"EPERM","bind":"EPERM"}\n')
        return
    (ROOT / "phase.txt").write_text("contained\n")
    sys.path.insert(0, str(ROOT / ".runtime"))
    for name in ("audit.py", "test_audit.py"):
        if (ROOT / name).read_bytes() != (ROOT / ".runtime" / name).read_bytes():
            raise RuntimeError("audit snapshot mismatch")
    # Capture third-party output and unittest failure details: may contain raw text.
    captured = io.StringIO()
    with contextlib.redirect_stdout(captured), contextlib.redirect_stderr(captured):
        upstream = Path(sys.argv[1]).resolve(strict=True)
        origin = verify_origin(upstream)
        import audit
        import test_audit
        mode = sys.argv[2]
        if mode == "all":
            suite = unittest.defaultTestLoader.loadTestsFromModule(test_audit)
            outcome = unittest.TextTestRunner(stream=io.StringIO()).run(suite)
            if not outcome.wasSuccessful():
                raise RuntimeError("test failure")
            origin["tests_passed"] = outcome.testsRun
            report = audit.render()
            if report != audit.render(tuple(reversed(audit.FIXTURE))):
                raise RuntimeError("nondeterministic report")
            source = (ROOT / "audit.py").read_text()
            origin["mutations"] = []
            for old, new, name in (
                ('if fields["evidence_id"] not in ALLOWLIST:', 'if False:', 'test_unknown'),
                ('return "missing_field"', 'return "parse_error"', 'test_missing'),
            ):
                if source.count(old) != 1:
                    raise RuntimeError("mutation location mismatch")
                try:
                    exec(compile(source.replace(old, new), "<synthetic-mutant>", "exec"), audit.__dict__)
                    outcome = unittest.TextTestRunner(stream=io.StringIO()).run(
                        unittest.TestSuite([test_audit.AuditTests(name)]))
                    if len(outcome.failures) != 1 or outcome.errors:
                        raise RuntimeError("mutation survived or errored")
                    origin["mutations"].append({"killed_by": name, "assertion_failures": 1})
                finally:
                    exec(compile(source, str(ROOT / "audit.py"), "exec"), audit.__dict__)
            (ROOT / "report.json").write_text(report)
            result = json.dumps(origin) + "\n"
            (ROOT / "execution.json").write_text(result)
        elif mode == "report":
            result = audit.render()
        elif mode == "test":
            suite = unittest.defaultTestLoader.loadTestsFromModule(test_audit)
            outcome = unittest.TextTestRunner(stream=io.StringIO()).run(suite)
            if not outcome.wasSuccessful():
                raise RuntimeError("test failure")
            origin["tests_passed"] = outcome.testsRun
            result = json.dumps(origin) + "\n"
        elif mode in {"mutant-allowlist", "mutant-missing"}:
            source = (ROOT / "audit.py").read_text()
            old, new = (
                ('if fields["evidence_id"] not in ALLOWLIST:', 'if False:')
                if mode == "mutant-allowlist" else
                ('return "missing_field"', 'return "parse_error"')
            )
            if source.count(old) != 1:
                raise RuntimeError("mutation location mismatch")
            exec(compile(source.replace(old, new), "<synthetic-mutant>", "exec"), audit.__dict__)
            name = "test_unknown" if mode == "mutant-allowlist" else "test_missing"
            outcome = unittest.TextTestRunner(stream=io.StringIO()).run(
                unittest.TestSuite([test_audit.AuditTests(name)]))
            if len(outcome.failures) != 1 or outcome.errors:
                raise RuntimeError("mutation survived or errored")
            result = json.dumps({"mutant": mode, "killed_by": name, "assertion_failures": 1}) + "\n"
        else:
            raise RuntimeError("invalid mode")
    sys.stdout.write(result)


if __name__ == "__main__":
    try:
        run()
    except BaseException as error:
        sys.stderr.write("BLOCKED: isolated execution failed (" + type(error).__name__ + "); no report emitted.\n")
        sys.exit(1)
