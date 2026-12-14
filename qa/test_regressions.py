# SPDX-License-Identifier: Apache-2.0
"""Regression tests for project handling and the document checks.

Pure Python: no latexdiff, sandbox or Flask needed (app.py's document check
is loaded from its source). The full API runs in the Docker QA pass.

    python3 qa/test_regressions.py
"""
import ast
import io
import os
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from archive import ArchiveError, extract_zip_bytes  # noqa: E402
from multifile import is_skipped_file, rank_main_candidates  # noqa: E402

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok  {name}")
    else:
        failed += 1
        print(f"  FAIL {name} {detail}")


def load_doc_check():
    src = open(os.path.join(ROOT, "app.py"), encoding="utf-8").read()
    tree = ast.parse(src)
    keep = {"_doc_env_positions", "document_env_problem", "document_env_message"}
    parts = [ast.get_source_segment(src, n) for n in tree.body
             if (isinstance(n, ast.FunctionDef) and n.name in keep)
             or (isinstance(n, ast.Assign) and any(getattr(t, "id", "") in ("_DOC_BEGIN", "_DOC_END") for t in n.targets))]
    ns = {}
    exec("\n".join(parts), ns)  # noqa: S102 - our own source, test only
    return ns["document_env_problem"], ns["document_env_message"]


def make_zip(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


FULL = "\\documentclass{article}\n\\begin{document}\nHi\n\\end{document}\n"

print("\\begin{document} / \\end{document} checked like latexdiff, version named")
problem, message = load_doc_check()
check("complete file passes", problem(FULL) is None)
check("body-only text passes", problem("Some text \\textbf{x}.") is None)
check("cut-off file: end_missing", (problem("\\documentclass{a}\n\\begin{document}\nx\n") or [None])[0] == "end_missing")
check("end without begin: begin_missing", (problem("x\n\\end{document}\n") or [None])[0] == "begin_missing")
p = problem("\\documentclass{gji}\n\\begin{document}\nx\n% \\end{document}\n")
check("a commented \\end{document} does not count", p and p[0] == "end_missing" and p[1]["end_commented"] == 1)
check("a commented \\begin{document} before the real one is ignored",
      problem("% \\begin{document}\n\\documentclass{a}\n\\begin{document}\nx\n\\end{document}") is None)
m = message([("revised", p)])
check("message names the revised version and explains the comment",
      m.startswith("Your revised version has \\begin{document} but no \\end{document}") and "comment" in m, m)

print("only .tex/.ltx files can be the main file")
files = {"elsarticle.dtx": "\\documentclass{ltxdoc}\n\\begin{document}\n\\DocInput{x}\n\\end{document}",
         "revised.tex": "\\documentclass{elsarticle}\n\\begin{document}\nx\n\\end{document}",
         "elsarticle.cls": "\\documentclass{article}"}
ranked = rank_main_candidates(files)
check("elsarticle.dtx is not a candidate; revised.tex is picked",
      [c["path"] for c in ranked] == ["revised.tex"], str([c["path"] for c in ranked]))
check(".ltx counts as a main file", [c["path"] for c in rank_main_candidates({"paper.ltx": FULL})] == ["paper.ltx"])

print(".bib files are skipped like figures")
check(".bib is skipped", is_skipped_file("refs/references.bib"))
big_bib = "@article{k, title={T}}\n" * 30000
r = extract_zip_bytes(make_zip({"main.tex": FULL, "references.bib": big_bib}))
check("a 673 KB .bib no longer rejects the project", "main.tex" in r and "references.bib" in r.skipped)

print("a zip inside the zip is refused for what it is")
try:
    extract_zip_bytes(make_zip({"main.tex": FULL, "Revised manuscript.zip": make_zip({"a.tex": "x"}) + b"0" * 600_000}))
    check("nested zip refused", False, "no error")
except ArchiveError as e:
    check("nested zip refused with nested_zip, not file_too_large", e.code == "nested_zip", e.code)

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
