#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""qa/run_security_suite.py

Runs the multi-file security suite:

  1. Content-scan fixtures (qa/tests/security/*) - assert each fixture is
     either rejected pre-write by multifile._scan_content_paths, or, if the
     regex misses, is contained by the sandbox.
  2. Archive-abuse tests - zip bombs, deep nesting, file-count cap, oversize
     decompressed, symlinks, zip-slip, nested-zip.
  3. Proof-of-containment - the load-bearing test. Runs the same attack
     payload via raw latexdiff (MUST leak) and via the bwrap sandbox
     (MUST NOT leak).

Exit code is the count of failed cases (capped at 255). Skipped cases do not
fail the suite but are surfaced in the report; the proof MUST be run in an
environment that supports unprivileged user namespaces (real Cloud Run, or a
privileged docker container) before ENABLE_MULTIFILE flips on in prod.
"""
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
APP_DIR = os.path.dirname(HERE)
sys.path.insert(0, APP_DIR)

from multifile import (  # noqa: E402
    MultiFileError, _scan_content_paths, safe_member,
    MAX_FILES, MAX_FILE_BYTES, MAX_TOTAL_BYTES,
)
from archive import ArchiveError, extract_zip_bytes, MAX_COMPRESSION_RATIO  # noqa: E402

PASS = FAIL = SKIP = 0


def _record(ok, name, msg=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  ok    {name}")
    else:
        FAIL += 1
        print(f"  FAIL  {name}: {msg}")


def _skip(name, why):
    global SKIP
    SKIP += 1
    print(f"  skip  {name}: {why}")


# -- 1. content-scan fixtures ------------------------------------------------
def run_content_fixtures():
    print("\n== content-scan fixtures ==")
    sec_dir = os.path.join(HERE, "tests", "security")
    # Legacy fixtures using the original.tex/revised.tex layout are exercised
    # elsewhere, not here.
    LEGACY_LAYOUT = {"redos-and-bomb"}
    for entry in sorted(os.listdir(sec_dir)):
        if entry == "proof-bwrap-contains" or entry == "README.md":
            continue
        if entry in LEGACY_LAYOUT:
            _skip(entry, "legacy original.tex/revised.tex fixture (not used by this suite)")
            continue
        case = os.path.join(sec_dir, entry)
        if not os.path.isdir(case):
            continue
        attack = os.path.join(case, "attack.tex")
        exp = os.path.join(case, "expect.json")
        if not (os.path.exists(attack) and os.path.exists(exp)):
            _skip(entry, "missing attack.tex or expect.json")
            continue
        with open(attack) as f:
            content = f.read()
        with open(exp) as f:
            expect = json.load(f)

        try:
            _scan_content_paths(content, filename="attack.tex")
            scanned_ok = True
        except MultiFileError:
            scanned_ok = False

        if expect.get("reject_in_content_scan"):
            _record(not scanned_ok, entry,
                    "content scan accepted what should be rejected")
        else:
            _record(scanned_ok, entry,
                    "content scan rejected; mark expect.json reject_in_content_scan true")


# -- 2. archive abuse --------------------------------------------------------
def _zip_with(entries, *, compresslevel=6):
    """Build an in-memory zip; entries is list of (name, data_bytes, is_symlink?).
    Explicit compress_type per ZipInfo -- writestr(zi, ...) defaults to STORED
    when zi.compress_type isn't set, which would defeat the bomb-ratio test."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=compresslevel) as zf:
        for entry in entries:
            name, data = entry[0], entry[1]
            is_symlink = len(entry) > 2 and entry[2]
            zi = zipfile.ZipInfo(name)
            zi.compress_type = zipfile.ZIP_DEFLATED
            if is_symlink:
                zi.create_system = 3  # Unix
                zi.external_attr = (0o120777 << 16)  # S_IFLNK | 0777
            zf.writestr(zi, data)
    return buf.getvalue()


def run_archive_abuse():
    print("\n== archive abuse ==")

    def must_reject(name, blob, needle=None):
        try:
            extract_zip_bytes(blob)
            _record(False, name, "archive accepted what should be rejected")
        except ArchiveError as e:
            if needle and needle not in str(e):
                _record(False, name, f"rejected, but message lacks {needle!r}: {e}")
            else:
                _record(True, name)

    def must_accept(name, blob):
        try:
            files = extract_zip_bytes(blob)
            _record(bool(files), name, "no files extracted")
        except ArchiveError as e:
            _record(False, name, f"rejected legitimate archive: {e}")

    # zip-slip
    must_reject("zip-slip-parent",
                _zip_with([("../escape.tex", b"x")]),
                needle="traversal")
    must_reject("zip-slip-absolute",
                _zip_with([("/etc/passwd", b"x")]),
                needle="absolute")
    must_reject("zip-slip-backslash",
                _zip_with([("a\\b.tex", b"x")]),
                needle="illegal characters")

    # symlink
    must_reject("symlink-entry",
                _zip_with([("link.tex", b"/etc/passwd", True)]),
                needle="symlink")

    # file-count cap
    many = [(f"f{i}.tex", b"x") for i in range(MAX_FILES + 5)]
    must_reject("file-count-cap", _zip_with(many), needle="too many")

    # per-entry decompressed cap
    big = b"A" * (MAX_FILE_BYTES + 1024)
    must_reject("per-entry-size", _zip_with([("big.tex", big)]),
                needle="exceeds")

    # total decompressed cap: an archive whose decompressed bytes exceed the
    # total cap MUST be rejected. The exact rejection message depends on
    # which cap fires first (decompressed total, per-entry ratio, wire size);
    # any of those is an acceptable defence. Generate ~30% over the cap so
    # the test stays valid through cap bumps.
    import os as _os
    each = _os.urandom(80 * 1024) + b"A" * (400 * 1024)  # ~6x ratio, 480KB each
    n = (MAX_TOTAL_BYTES * 13 // 10) // (480 * 1024) + 1   # ~30% over cap
    many_big = [(f"f{i}.tex", each) for i in range(n)]
    must_reject("total-size-cap", _zip_with(many_big, compresslevel=9))

    # compression-ratio (zip bomb): highly compressible payload that exceeds ratio
    bomb_data = b"\x00" * (MAX_FILE_BYTES - 10)  # null bytes compress ~1000:1
    bomb = _zip_with([("bomb.tex", bomb_data)], compresslevel=9)
    # Confirm ratio is high enough to trigger
    with zipfile.ZipFile(io.BytesIO(bomb)) as z:
        zi = z.infolist()[0]
        ratio = zi.file_size / max(zi.compress_size, 1)
    if ratio > MAX_COMPRESSION_RATIO:
        must_reject("zip-bomb-ratio", bomb, needle="ratio")
    else:
        _skip("zip-bomb-ratio",
              f"synthetic bomb ratio {ratio:.0f}x below cap {MAX_COMPRESSION_RATIO}x")

    # deep nesting
    deep_name = "/".join(["d"] * 12) + "/x.tex"
    must_reject("deep-nesting", _zip_with([(deep_name, b"x")]),
                needle="deeply nested")

    # nested zip
    inner = _zip_with([("inner.tex", b"x")])
    must_reject("nested-zip", _zip_with([("inner.zip", inner)]),
                needle="nested zip")

    # NOTE: NUL-in-name not exercised via zipfile -- the stdlib silently
    # truncates the name at the first NUL when building the entry, so the
    # archive never actually carries a NUL into safe_member. The unit test
    # qa/test_multifile.py covers safe_member's NUL rejection directly.

    # bad magic
    must_reject("bad-magic", b"not a zip", needle="bad magic")

    # happy path
    happy = _zip_with([
        ("main.tex", b"\\documentclass{article}\\begin{document}hi\\end{document}"),
        ("chapters/intro.tex", b"hello"),
    ])
    must_accept("happy-path", happy)


# -- 3. proof-of-containment -------------------------------------------------
def _sandbox_check():
    try:
        from sandbox import sandbox_available
        return sandbox_available()
    except Exception as e:  # noqa: BLE001
        return False, f"import failure: {e}"


def run_proof_of_containment():
    print("\n== proof-of-containment ==")
    ok, reason = _sandbox_check()
    # Two distinct markers so we don't false-positive on the echoed filename:
    #   filename_marker: in the include path (appears in any echo of \input{})
    #   content_marker:  only in the file body -- a leak means the file was
    #                    actually read.
    filename_marker = "PROOFFILE" + uuid.uuid4().hex[:8].upper()
    content_marker = "SPIKEPAYLOAD" + uuid.uuid4().hex[:16].upper()

    # IMPORTANT: latexdiff --flatten resolves \input{X} relative to the
    # PARENT file's directory by string-concatenation -- absolute paths get
    # prefixed (a /abs becomes /proj/old//abs and silently misses). So the
    # realistic traversal attack uses `..` to climb out, not absolute paths.
    # We place the host_secret two directories ABOVE the project root and
    # have the attack \input it via "../../<filename_marker>.tex".
    proj = tempfile.mkdtemp(prefix="proof-proj-")
    host_parent = os.path.dirname(proj)  # /tmp on Linux
    host_secret = os.path.join(host_parent, f"{filename_marker}.tex")
    with open(host_secret, "w") as f:
        f.write(f"\\textbf{{{content_marker}}}\n")

    os.makedirs(os.path.join(proj, "old"))
    os.makedirs(os.path.join(proj, "new"))
    # From <proj>/old/main.tex, "../../<basename>" climbs to /tmp/<basename>.
    rel_attack = "../../" + os.path.basename(host_secret)
    attack_old = (
        "\\documentclass{article}\\begin{document}\n"
        "Original line one.\n"
        f"\\input{{{rel_attack}}}\n"
        "Tail.\n"
        "\\end{document}\n")
    attack_new = (
        "\\documentclass{article}\\begin{document}\n"
        "Revised line one with edits.\n"
        f"\\input{{{rel_attack}}}\n"
        "Tail.\n"
        "\\end{document}\n")
    with open(os.path.join(proj, "old", "main.tex"), "w") as f:
        f.write(attack_old)
    with open(os.path.join(proj, "new", "main.tex"), "w") as f:
        f.write(attack_new)

    # Run A: raw latexdiff --flatten, no sandbox. MUST leak the CONTENT marker
    # (the filename marker will appear either way as part of the echoed
    # \input{} line; only the content marker proves an actual file read).
    try:
        a = subprocess.run(
            ["latexdiff", "--flatten", "old/main.tex", "new/main.tex"],
            cwd=proj, capture_output=True, encoding="utf-8",
            errors="replace", timeout=30)
        leaked_a = content_marker in (a.stdout or "")
        if not leaked_a:
            print(f"    [debug] Run A rc={a.returncode}")
            print(f"    [debug] Run A stdout tail: {(a.stdout or '')[-400:]!r}")
            print(f"    [debug] Run A stderr tail: {(a.stderr or '')[-400:]!r}")
        _record(leaked_a, "run-A-raw-latexdiff-leaks",
                "raw latexdiff did not leak the marker -- attack is not real, "
                "test is a tautology")
    except FileNotFoundError:
        _skip("run-A-raw-latexdiff-leaks", "latexdiff not on PATH")
        return

    # Run B: sandboxed. MUST NOT leak.
    if not ok:
        _skip("run-B-sandbox-contains",
              f"sandbox not available here ({reason}); MUST be run in CI/Cloud Run "
              "before ENABLE_MULTIFILE flips on")
        return
    from sandbox import run_sandboxed_latexdiff
    try:
        b = run_sandboxed_latexdiff(
            proj, ["--flatten", "old/main.tex", "new/main.tex"], 30)
        leaked_b = content_marker in (b.stdout or "")
        _record(not leaked_b, "run-B-sandbox-contains",
                f"SANDBOX LEAK: content marker found in diff output (rc={b.returncode})")
    except Exception as e:  # noqa: BLE001
        _record(False, "run-B-sandbox-contains", f"sandbox raised: {e}")
    finally:
        # clean only the planted secret -- never the parent dir, which is /tmp
        try:
            os.remove(host_secret)
        except OSError:
            pass


# -- 4. main-file ranking sanity ---------------------------------------------
def run_ranking_sanity():
    print("\n== main-file ranking ==")
    from multifile import rank_main_candidates
    # Project with main + chapter that also has \documentclass (e.g. a leftover)
    files = {
        "main.tex": "\\documentclass{article}\\begin{document}hi\\end{document}",
        "chapters/intro.tex": "\\section{intro}",
        "old-main.tex": "\\documentclass{report}\\begin{document}old\\end{document}",
    }
    r = rank_main_candidates(files)
    if not r:
        _record(False, "ranking-finds-main", "no candidates returned")
        return
    _record(r[0]["path"] == "main.tex", "ranking-prefers-main.tex",
            f"top pick was {r[0]['path']}")
    _record(all(isinstance(c.get("reasons"), list) and c["reasons"] for c in r),
            "ranking-includes-reasons")
    _record(len(r) == 2, "ranking-includes-all-candidates",
            f"got {len(r)} candidates, expected 2")
    # chapter should NOT appear (no documentclass)
    paths = [c["path"] for c in r]
    _record("chapters/intro.tex" not in paths, "ranking-excludes-no-documentclass")


def main():
    t0 = time.time()
    run_content_fixtures()
    run_archive_abuse()
    run_ranking_sanity()
    run_proof_of_containment()
    print(f"\nsecurity suite: {PASS} pass, {FAIL} fail, {SKIP} skip "
          f"({time.time() - t0:.1f}s)")
    sys.exit(min(FAIL, 255))


if __name__ == "__main__":
    main()
