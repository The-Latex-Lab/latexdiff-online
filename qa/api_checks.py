# SPDX-License-Identifier: Apache-2.0
"""Checks against a running API.

    docker build -t latexdiff-online .
    docker run -d --name ldqa --privileged -e ENABLE_MULTIFILE=1 -p 127.0.0.1:8090:8080 latexdiff-online
    python3 qa/api_checks.py http://127.0.0.1:8090 [container-name]

With a container name it also reads `docker logs` for the false "Worker exited" lines.
"""
import io
import json
import subprocess
import sys
import urllib.request
import uuid
import zipfile

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8090"
CONTAINER = sys.argv[2] if len(sys.argv) > 2 else ""
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"  ok   {name}")
    else:
        failed += 1
        print(f"  FAIL {name}  ({detail})")


def post_json(payload):
    req = urllib.request.Request(BASE + "/api/diff", data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=90) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def post_zips(old_files, new_files):
    boundary = uuid.uuid4().hex
    body = io.BytesIO()
    for field, files in (("old_zip", old_files), ("new_zip", new_files)):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for name, content in files.items():
                z.writestr(name, content)
        body.write(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{field}.zip\"\r\nContent-Type: application/zip\r\n\r\n".encode())
        body.write(buf.getvalue())
        body.write(b"\r\n")
    body.write(f"--{boundary}--\r\n".encode())
    req = urllib.request.Request(BASE + "/api/diff", data=body.getvalue(), headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


DOC = "\\documentclass{article}\n\\begin{document}\n%s\n\\end{document}\n"
print(f"LaTeXdiff API checks against {BASE}")

# an incomplete file is named.
status, body = post_json({"old_tex": DOC % "Hello world.", "new_tex": "\\documentclass{article}\n\\begin{document}\nHello there.\n"})
msg = json.dumps(body)
check("the revised text without \\end{document} is refused and named", status == 422 and body.get("error_code") == "document_env_unpaired" and "revised" in msg.lower(), f"{status} {msg[:200]}")
status, body = post_json({"old_tex": "\\documentclass{article}\n\\begin{document}\nHello.\n", "new_tex": DOC % "Hello there."})
check("the original text without \\end{document} is named", status == 422 and "original" in json.dumps(body).lower(), f"{status} {json.dumps(body)[:200]}")
status, body = post_json({"old_tex": DOC % "Hello world.", "new_tex": DOC % "Hello brave world."})
check("a normal pair still diffs", status == 200 and "DIFadd" in json.dumps(body), f"{status} {json.dumps(body)[:160]}")

# a class source (.dtx) at the root is never the main file.
dtx = "% \\iffalse\n\\documentclass{ltxdoc}\n\\begin{document}\n\\DocInput{elsarticle.dtx}\n\\end{document}\n% \\fi\n"
main_old = DOC % "Our main paper text."
main_new = DOC % "Our main paper text, revised."
status, body = post_zips({"elsarticle.dtx": dtx, "main.tex": main_old}, {"elsarticle.dtx": dtx, "main.tex": main_new})
check("with elsarticle.dtx at the root, main.tex is the main file", status == 200 and "revised" in json.dumps(body) and "unsafe include" not in json.dumps(body), f"{status} {json.dumps(body)[:220]}")

# a large .bib does not reject the project.
bib = "".join(f"@article{{k{i}, author = {{A. Author}}, title = {{Title number {i} with some words}}, journal = {{J}}, year = {{2020}}}}\n" for i in range(9000))
check("the test .bib is over 500 KB", len(bib.encode()) > 500 * 1024, f"{len(bib.encode())} bytes")
status, body = post_zips({"main.tex": main_old, "references.bib": bib}, {"main.tex": main_new, "references.bib": bib})
check("a project with a large .bib diffs", status == 200 and "exceeds" not in json.dumps(body), f"{status} {json.dumps(body)[:220]}")

# a zip inside the zip gets its own message.
inner = io.BytesIO()
with zipfile.ZipFile(inner, "w") as z:
    z.writestr("x.tex", DOC % "inner")
status, body = post_zips({"main.tex": main_old, "figures.zip": inner.getvalue().decode("latin-1")}, {"main.tex": main_new})
text = json.dumps(body).lower()
check("a zip inside the zip is refused as a nested zip, not as too large", status == 400 and ("nested" in text or "zip inside" in text) and "exceeds" not in text, f"{status} {json.dumps(body)[:220]}")

# no false "Worker exited" lines.
if CONTAINER:
    logs = subprocess.run(["docker", "logs", CONTAINER], capture_output=True, text=True)
    lines = (logs.stdout + logs.stderr).splitlines()
    exited = [l for l in lines if "Worker exited" in l]
    check("no \"Worker exited\" lines after the diffs (tini reaps the sandbox's processes)", not exited, "; ".join(exited[:3]))

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
