#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the multi-file security guards (pure Python, no latexdiff).
Run: python3 qa/test_multifile.py"""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from multifile import write_project, safe_member, MultiFileError  # noqa: E402

PASS = FAIL = 0


def expect_reject(desc, fn):
    global PASS, FAIL
    try:
        fn(); FAIL += 1; print(f"  FAIL (should reject): {desc}")
    except MultiFileError:
        PASS += 1; print(f"  ok  reject: {desc}")


def expect_ok(desc, fn):
    global PASS, FAIL
    try:
        fn(); PASS += 1; print(f"  ok  accept: {desc}")
    except Exception as e:  # noqa: BLE001
        FAIL += 1; print(f"  FAIL (should accept): {desc} -> {e}")


# --- key validation ---
expect_reject("absolute key", lambda: safe_member("/etc/passwd"))
expect_reject("parent traversal key", lambda: safe_member("../secret.tex"))
expect_reject("embedded traversal key", lambda: safe_member("a/../../b.tex"))
expect_reject("backslash key", lambda: safe_member("a\\b.tex"))
expect_reject("nul byte key", lambda: safe_member("a\x00.tex"))
expect_ok("nested relative key", lambda: safe_member("chapters/intro.tex"))

# --- project writing + content scan ---
def w(files, main):
    with tempfile.TemporaryDirectory() as t:
        return write_project(files, main, os.path.join(t, "p"))

expect_ok("valid 2-file project", lambda: w(
    {"main.tex": r"\documentclass{article}\begin{document}\input{intro}\end{document}",
     "intro.tex": "Hello."}, "main.tex"))
expect_reject("content \\input traversal", lambda: w(
    {"main.tex": r"\input{../../../etc/passwd}"}, "main.tex"))
expect_reject("content absolute \\include", lambda: w(
    {"main.tex": r"\include{/etc/shadow}"}, "main.tex"))
expect_reject("content \\includegraphics traversal", lambda: w(
    {"main.tex": r"\includegraphics{../../host.png}"}, "main.tex"))
expect_reject("main not in files", lambda: w({"a.tex": "x"}, "b.tex"))
expect_reject("empty project", lambda: w({}, "main.tex"))
expect_reject("oversized file", lambda: w({"main.tex": "x" * (600 * 1024)}, "main.tex"))

print(f"\nmultifile guards: {PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
