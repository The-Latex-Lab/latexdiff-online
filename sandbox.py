# SPDX-License-Identifier: Apache-2.0
"""bubblewrap sandbox wrapper for latexdiff.

This is the security boundary for multi-file diffs (see SECURITY.md). It
confines latexdiff's filesystem view to the per-request project directory so
a malicious `\\input{/etc/passwd}` resolves to nothing, with no network and
no server environment.

Public surface:
  - run_sandboxed_latexdiff(project_root, args, timeout) -> CompletedProcess
  - run_limited(cmd, timeout, cpu_seconds) -> CompletedProcess  # single-file mode
  - sandbox_available() -> (bool, str)        # used by app.py startup probe
  - SandboxUnavailable, SandboxOutputTooLarge # raise paths

Do not edit casually. Any change here re-runs the proof-of-containment test
(qa/tests/security/proof-bwrap-contains/) before merge.
"""
import os
import subprocess
import tempfile
import threading

BWRAP = "/usr/bin/bwrap"
LATEXDIFF = "/usr/bin/latexdiff"
PRLIMIT = "/usr/bin/prlimit"

# Layered with app.py SUBPROCESS_TIMEOUT (30s wall). CPU rlimit catches busy
# loops that don't tick wall-time.
RLIMIT_CPU_SECONDS = 15
# Two diffs run at once on a 512 MiB instance, so each gets well under half.
# Real papers need 15 to 25 MiB; tangled 4 MB projects reached 457 MiB.
RLIMIT_AS_BYTES = 224 * 1024 * 1024
RLIMIT_FSIZE_BYTES = 5 * 1024 * 1024
RLIMIT_NPROC = 32
RLIMIT_NOFILE = 64

# Hard cap on the diff we send back. Output goes to a file under the
# RLIMIT_FSIZE cap, so a flatten bomb never sits in this process's memory.
MAX_FLATTEN_OUTPUT_BYTES = 3 * 1024 * 1024
MAX_STDERR_BYTES = 64 * 1024

# bwrap's own process stays visible as /proc/1 inside the sandbox, so it must
# not carry the server's environment.
SANDBOX_LAUNCH_ENV = {"PATH": "/usr/bin:/bin"}


class SandboxUnavailable(RuntimeError):
    """bwrap is missing or refuses to set up a namespace. Caller must
    hard-fail the request -- no silent fallback path."""


class SandboxOutputTooLarge(RuntimeError):
    pass


def _limit_args(cpu_seconds=RLIMIT_CPU_SECONDS):
    """prlimit sets the limits and then runs the command, so no Python code
    runs between fork and exec (preexec_fn is unsafe with gunicorn threads)."""
    return [
        PRLIMIT,
        f"--cpu={cpu_seconds}",
        f"--as={RLIMIT_AS_BYTES}",
        f"--fsize={RLIMIT_FSIZE_BYTES}",
        f"--nproc={RLIMIT_NPROC}",
        f"--nofile={RLIMIT_NOFILE}",
        "--",
    ]


def _bwrap_cmd(project_root):
    """Build the bwrap argv that wraps latexdiff. `project_root` is mounted
    at /work and is the only writable host-backed path inside the sandbox."""
    cmd = [
        BWRAP,
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind", "/etc/alternatives", "/etc/alternatives",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--bind", project_root, "/work",
        "--chdir", "/work",
        "--clearenv",
        "--setenv", "PATH", "/usr/bin:/bin",
        "--setenv", "HOME", "/tmp",
        "--uid", "65534",
        "--gid", "65534",
        "--cap-drop", "ALL",
    ]
    if os.path.isdir("/lib64"):
        cmd += ["--ro-bind", "/lib64", "/lib64"]
    return cmd


def sandbox_available():
    """Probe: can we actually launch an unprivileged bwrap here? Used by the
    app.py startup probe and by CI. Returns (ok, message)."""
    if not os.path.exists(BWRAP):
        return False, f"{BWRAP} not present"
    if not os.path.exists(LATEXDIFF):
        return False, f"{LATEXDIFF} not present"
    if not os.path.exists(PRLIMIT):
        return False, f"{PRLIMIT} not present"
    try:
        r = subprocess.run(
            _bwrap_cmd("/tmp") + ["--", "/usr/bin/true"],
            capture_output=True, encoding="utf-8", errors="replace",
            timeout=10, env=SANDBOX_LAUNCH_ENV,
        )
    except FileNotFoundError as e:
        return False, f"bwrap exec failed: {e}"
    except subprocess.TimeoutExpired:
        return False, "bwrap probe timed out"
    if r.returncode != 0:
        return False, f"bwrap probe rc={r.returncode}: {r.stderr.strip()[:300]}"
    return True, "ok"


def _keep_tail(stream, sink):
    """Drain a pipe, keeping only the last MAX_STDERR_BYTES (warnings can run
    to megabytes and must neither fill memory nor stop the run)."""
    buf = b""
    for chunk in iter(lambda: stream.read(65536), b""):
        buf = (buf + chunk)[-MAX_STDERR_BYTES:]
    sink.append(buf)


def run_limited(cmd, timeout, cpu_seconds=RLIMIT_CPU_SECONDS, env=None):
    """Run `cmd` under the rlimits. stdout goes to a temporary file (capped by
    RLIMIT_FSIZE), stderr through a pipe of which only the tail is kept.
    Returns a CompletedProcess with decoded text. Raises SandboxOutputTooLarge;
    the caller handles TimeoutExpired."""
    with tempfile.TemporaryFile() as out:
        try:
            proc = subprocess.Popen(
                _limit_args(cpu_seconds) + list(cmd),
                stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.PIPE,
                env=SANDBOX_LAUNCH_ENV if env is None else env,
            )
        except FileNotFoundError as e:
            raise SandboxUnavailable(str(e))
        tail = []
        reader = threading.Thread(target=_keep_tail, args=(proc.stderr, tail), daemon=True)
        reader.start()
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
        finally:
            reader.join(5)
            proc.stderr.close()
        size = out.seek(0, os.SEEK_END)
        if size > MAX_FLATTEN_OUTPUT_BYTES:
            raise SandboxOutputTooLarge(
                f"diff output exceeds {MAX_FLATTEN_OUTPUT_BYTES} bytes")
        out.seek(0)
        stdout_b = out.read()
    stderr_b = tail[0] if tail else b""
    return subprocess.CompletedProcess(
        args=cmd, returncode=proc.returncode,
        stdout=stdout_b.decode("utf-8", errors="replace"),
        stderr=stderr_b.decode("utf-8", errors="replace"),
    )


def run_sandboxed_latexdiff(project_root, latexdiff_args, timeout):
    """Run latexdiff with the given args inside bwrap, with project_root
    bind-mounted as /work. `latexdiff_args` should reference paths INSIDE the
    sandbox (i.e. relative to /work).

    Returns a subprocess.CompletedProcess (rc, stdout, stderr). Raises
    SandboxUnavailable / SandboxOutputTooLarge on those failure modes.
    Caller handles subprocess.TimeoutExpired.
    """
    if not isinstance(project_root, str) or not os.path.isdir(project_root):
        raise ValueError(f"project_root must be an existing dir: {project_root!r}")
    project_root = os.path.realpath(project_root)

    cmd = _bwrap_cmd(project_root) + ["--", LATEXDIFF] + list(latexdiff_args)
    result = run_limited(cmd, timeout)
    # "bwrap couldn't set up namespace" is its own failure mode, not a
    # latexdiff_error.
    if result.returncode != 0 and "No permissions to create new namespace" in result.stderr:
        raise SandboxUnavailable(result.stderr.strip()[:300])
    return result


def unsandboxed_latexdiff_for_proof_test(project_root, latexdiff_args, timeout):
    """ONLY for qa/tests/security/proof-bwrap-contains/. Runs latexdiff WITHOUT
    bwrap so the proof test can show the same payload leaks absent the sandbox.
    Not callable from app.py."""
    return subprocess.run(
        [LATEXDIFF] + list(latexdiff_args),
        cwd=project_root,
        capture_output=True, encoding="utf-8", errors="replace", timeout=timeout,
    )
