# SPDX-License-Identifier: Apache-2.0
"""Security review checks (sandbox environment, scanner forms, memory and
output limits, zip handling, CORS and proxy settings, development server).

Runs inside the image, privileged so bwrap can make namespaces:
    docker run --rm --privileged -e PLANTED_TEST_VALUE=planted-value-123 \\
        -v "$PWD":/src:ro -w /src --entrypoint python3 latexdiff-online \\
        qa/test_security_limits.py
"""
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
APP_DIR = os.path.dirname(HERE)
sys.path.insert(0, APP_DIR)
os.environ["ENABLE_MULTIFILE"] = "1"

import app as app_module  # noqa: E402
from archive import ArchiveError, extract_zip_bytes  # noqa: E402
from multifile import MultiFileError, _scan_content_paths  # noqa: E402
from sandbox import run_sandboxed_latexdiff  # noqa: E402

PLANTED = os.environ.get("PLANTED_TEST_VALUE", "")
DOC = "\\documentclass{article}\n\\begin{document}\n%s\n\\end{document}\n"
passed = failed = 0


def ok(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok   {name}")
    else:
        failed += 1
        print(f"  FAIL {name} {detail}")


client = app_module.app.test_client()


def post_files(old, new, ip):
    r = client.post("/api/diff", json={"old_files": old, "new_files": new},
                    environ_base={"REMOTE_ADDR": ip})
    return r.status_code, r.get_json()


def mkzip(files):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return bio.getvalue()


print("Sandbox environment")
ok("a planted value is set for this run", bool(PLANTED))
with tempfile.TemporaryDirectory() as t:
    os.chmod(t, 0o755)
    os.makedirs(f"{t}/old")
    os.makedirs(f"{t}/new")
    open(f"{t}/old/main.tex", "w").write(DOC % "old")
    # Straight into the sandbox, skipping the scanner, as an attacker who
    # found a form the scanner misses would.
    open(f"{t}/new/main.tex", "w").write(DOC % "\\verbatiminput*{../../proc/1/environ}")
    r = run_sandboxed_latexdiff(t, ["--flatten", "--encoding=utf8", "old/main.tex", "new/main.tex"], 30)
    ok("the sandbox's process 1 holds no server environment",
       PLANTED and PLANTED not in r.stdout and "PATH=/usr/bin:/bin" in r.stdout,
       r.stdout[-300:])

print("Scanner forms latexdiff reads")
for attack in ["\\verbatiminput*{../../proc/1/environ}",
               "\\verbatiminput * {../x}",
               "\\lstinputlisting*[x]{../x}",
               "\\inputfrom{/proc/1/}{environ}",
               "\\includefrom{a}{../../x}",
               "\\subimport{..}{x}",
               "\\import{ok/}{../../x}"]:
    try:
        _scan_content_paths(attack)
        ok(f"refused {attack}", False)
    except MultiFileError:
        ok(f"refused {attack}", True)
for fine in ["\\input{chapters/intro}", "\\import{chapters/}{intro}",
             "\\includegraphics{fig/a.png}\n{\\small A caption}",
             "\\input{intro} {\\bf next}", "\\verbatiminput{a.txt}{\\it x}",
             "\\verbatiminput*{code/a.py}", "\\includegraphics[width=2cm]{fig/a.png}"]:
    try:
        _scan_content_paths(fine)
        ok(f"allowed {fine}", True)
    except MultiFileError as e:
        ok(f"allowed {fine}", False, str(e))
code, body = post_files({"main.tex": DOC % "a"}, {"main.tex": DOC % "\\verbatiminput*{../../proc/1/environ}"}, "10.0.0.1")
ok("the API refuses the starred attack", code == 400 and body["failure_category"] == "multifile_rejected", body)

print("Memory and output limits")
loop = {"main.tex": DOC % "\\input{a}", "a.tex": ("x " * 2000) + "\n\\input{a}\n\\input{a}\n"}
t0 = time.time()
code, body = post_files(loop, loop, "10.0.0.2")
ok("a self-including project fails cleanly", code in (422, 504), (code, body and body.get("error")))
ok("...within the time limit", time.time() - t0 < 35, round(time.time() - t0, 1))
from sandbox import SandboxOutputTooLarge, run_limited  # noqa: E402
try:
    run_limited(["/usr/bin/perl", "-e", "print 'x' x 4000000"], 30)
    ok("output over 3 MB is refused, never read into memory", False)
except SandboxOutputTooLarge:
    ok("output over 3 MB is refused, never read into memory", True)
r = run_limited(["/usr/bin/perl", "-e", "print 'x' x 2000000"], 30)
ok("output under the cap comes back whole", r.returncode == 0 and len(r.stdout) == 2000000)
code, msg = app_module.explain_latexdiff_error("Out of memory in perl:util:safesysmalloc")
ok("perl running out of memory gets a plain message", code == "too_complex" and "smaller part" in msg)
import signal  # noqa: E402
for sig in (signal.SIGXCPU, signal.SIGKILL):
    code, msg = app_module.explain_latexdiff_error("Deep recursion on subroutine", -sig)
    ok(f"latexdiff stopped by {sig.name} gets the plain message", code == "too_complex", code)
code, msg = app_module.explain_latexdiff_error("something else", 255)
ok("other failures keep the generic code", code == "latexdiff_failed", code)
r = app_module.run_limited(["/usr/bin/perl", "-e", "1 while 1"], 30, cpu_seconds=1)
ok("the CPU limit stops a busy latexdiff (a signal mapped to the plain message)",
   r.returncode in app_module._STOPPED_BY_LIMIT, r.returncode)
code, _ = app_module.explain_latexdiff_error("", r.returncode)
ok("...and that stop gets too_complex", code == "too_complex", code)
from sandbox import _bwrap_cmd  # noqa: E402
r = app_module.run_limited(_bwrap_cmd("/tmp") + ["--", "/usr/bin/perl", "-e", "1 while 1"], 30, cpu_seconds=1)
code, _ = app_module.explain_latexdiff_error("Deep recursion", r.returncode)
ok("a CPU stop inside the sandbox gets too_complex too", code == "too_complex", (r.returncode, code))
r = client.post("/api/diff", json={"old_tex": DOC % "Hello world.", "new_tex": DOC % "Hello there world."},
                environ_base={"REMOTE_ADDR": "10.0.0.4"})
ok("single-file diffs still work", r.status_code == 200 and "\\DIFadd" in r.get_json()["diff_tex"])
ok("single-file runs latexdiff without the server environment",
   app_module.run_latexdiff(["--version"]).returncode == 0)

print("Badly formed requests get a 400, never a 500")
for name, body in {
        "non-string file content": {"old_files": {"main.tex": DOC % "a", "b.tex": 5}, "new_files": {"main.tex": DOC % "b"}},
        "main_old not a string": {"old_files": {"main.tex": DOC % "a"}, "new_files": {"main.tex": DOC % "b"}, "main_old": ["x"]},
        "old_files a list": {"old_files": ["x"], "new_files": {"main.tex": DOC % "b"}}}.items():
    r = client.post("/api/diff", json=body, environ_base={"REMOTE_ADDR": "10.0.9.%d" % len(name)})
    ok(name, r.status_code == 400, r.status_code)

print("Zip handling")
bomb = mkzip({"main.tex": DOC % "a", "fig.png": b"\0" * (512 * 1024 * 1024)})
t0 = time.time()
files = extract_zip_bytes(bomb)
ok("a huge figure is not decompressed", time.time() - t0 < 1.0 and "fig.png" in files.skipped,
   round(time.time() - t0, 2))
enc = bytearray(mkzip({"main.tex": DOC % "a"}))
enc[enc.find(b"PK\x03\x04") + 6] |= 1
enc[enc.find(b"PK\x01\x02") + 8] |= 1
try:
    extract_zip_bytes(bytes(enc))
    ok("a password-protected entry is a 400", False)
except ArchiveError as e:
    ok("a password-protected entry is a 400", e.code == "zip_encrypted", e.code)
bad = bytearray(mkzip({"main.tex": DOC % ("a" * 5000)}))
i = bad.find(b"PK\x03\x04") + 30 + len("main.tex") + 20
bad[i:i + 8] = b"\xff" * 8
try:
    extract_zip_bytes(bytes(bad))
    ok("damaged compressed data is a 400", False)
except ArchiveError as e:
    ok("damaged compressed data is a 400", e.code == "zip_corrupt", e.code)

print("Settings for self-hosted copies")


def app_with(env, code):
    full = {k: v for k, v in os.environ.items() if k not in ("ALLOWED_ORIGINS", "TRUSTED_PROXY_HOPS")}
    full.update(env)
    r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, %r)\n" % APP_DIR + code],
                       capture_output=True, text=True, env=full)
    return r.stdout.strip() or r.stderr.strip()[-300:]


probe_cors = ("import app; c = app.app.test_client(); "
              "r = c.get('/health', headers={'Origin': 'https://example.org'}); "
              "print(r.headers.get('Access-Control-Allow-Origin'))")
ok("no cross-site calls unless ALLOWED_ORIGINS is set", app_with({}, probe_cors) == "None")
ok("ALLOWED_ORIGINS allows the listed site",
   app_with({"ALLOWED_ORIGINS": "https://example.org"}, probe_cors) == "https://example.org")
probe_ip = ("import app\nfrom flask import request\n"
            "@app.app.route('/_ip')\ndef _ip(): return request.remote_addr\n"
            "c = app.app.test_client(); print(c.get('/_ip', headers={'X-Forwarded-For': '1.2.3.4'},"
            " environ_base={'REMOTE_ADDR': '9.9.9.9'}).get_data(as_text=True))")
ok("TRUSTED_PROXY_HOPS=0 ignores X-Forwarded-For", app_with({"TRUSTED_PROXY_HOPS": "0"}, probe_ip) == "9.9.9.9")
ok("one trusted hop by default", app_with({}, probe_ip) == "1.2.3.4")
src = open(os.path.join(APP_DIR, "app.py")).read()
ok("the development server never turns the debugger on by default",
   "debug=True" not in src and re.search(r'debug=os\.environ\.get\("FLASK_DEBUG"\) == "1"', src))

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
