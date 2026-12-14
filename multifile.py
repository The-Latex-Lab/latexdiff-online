# SPDX-License-Identifier: Apache-2.0
"""Multi-file project support for /api/diff.

Two related concerns live here:

  1. Path/content guards (`safe_member`, `_scan_content_paths`, `write_project`).
     Defence-in-depth sieve that runs BEFORE we write anything to disk. Catches
     the common attack shapes early so the caller gets a clean 400. The real
     security guarantee is the bwrap sandbox in `sandbox.py` -- this layer
     exists so a malicious upload doesn't even reach it for the easy cases.

  2. Main-file detection (`rank_main_candidates`). Multi-file projects can
     contain several files with `\\documentclass`. We rank candidates and
     return the full ranking + reasons -- never a silent pick.

Caps here are mirrored by the archive layer (`archive.py`) so JSON uploads
(direct {path: content}) and zip uploads share the same budget.
"""
import os
import posixpath
import re

# --- caps ------------------------------------------------------------------
MAX_FILES = 100        # TeX source files kept per project
MAX_ENTRIES = 2000     # all entries in an archive, figures included (bounds the walk)
MAX_FILE_BYTES = 500 * 1024
# 4 MB fits real conference papers (2 MB was too tight); the per-file,
# ratio and wire caps and the sandbox's memory limit bound the rest.
MAX_TOTAL_BYTES = 4 * 1024 * 1024  # 4 MB decompressed
MAX_PATH_DEPTH = 8                 # chapters/sub/sub/sub/...
MAX_PATH_LEN = 255


# --- include-like directives we know about --------------------------------
#
# IMPORTANT: this is a best-effort regex sieve. TeX syntax is open-ended (the
# preamble can redefine \input, change catcodes, do \csname...\endcsname, etc),
# so we never claim "no traversal possible because the regex passed". The
# bwrap sandbox is what makes the guarantee. This regex is here to:
#   - reject the obvious cases up-front with a friendly 400, and
#   - feed the security fixture suite, which enumerates the known variants.
#
# Covered: braced and no-brace forms of \input, plus \include, \subfile,
# \subfileinclude, \import, \subimport, \includestandalone, \includegraphics,
# \bibliography, \addbibresource, \lstinputlisting, \verbatiminput,
# \InputIfFileExists, \openin, \read.
#
# `\csname input\endcsname{...}` is matched by a separate scanner below
# (catcode/csname tricks).
# Starred forms are covered (latexdiff reads \verbatiminput*{path} without
# adding .tex). \import{dir}{file}, \inputfrom, \includefrom and their sub-
# forms take the directory first, so both of their arguments are checked.
#
# Commands are found with one regex and their arguments read left to right
# (_include_args), never by a pattern that can backtrack: crafted text such as
# "\\input[" repeated, or a command followed by long runs of spaces, made the
# old patterns take minutes. The patterns below use possessive quantifiers
# (Python 3.11+) for the same reason.
_ONE_ARG_COMMANDS = {
    "input", "include", "subfile", "subfileinclude", "includestandalone",
    "includegraphics", "bibliography", "addbibresource", "lstinputlisting",
    "verbatiminput", "InputIfFileExists",
}
_TWO_ARG_COMMANDS = {
    "import", "subimport", "inputfrom", "subinputfrom", "includefrom", "subincludefrom",
}
_INCLUDE_COMMAND = re.compile(
    r"\\(" + "|".join(sorted(_ONE_ARG_COMMANDS | _TWO_ARG_COMMANDS, key=len, reverse=True))
    + r")(?![A-Za-z0-9_])"
)
# Longest option list or file argument read; longer or unclosed is refused.
MAX_ARG_CHARS = 4096
_SPACES = re.compile(r"\s*+")
_BARE_NAME = re.compile(r"[^\s\\{}%]++")
# No-brace `\input foo.tex` (TeX accepts this form -- regex stops at whitespace
# or backslash to avoid swallowing the next macro). Brace-only directives like
# \include do NOT have a no-brace form.
_NOBRACE_INPUT = re.compile(
    r"\\input\s++([^\s\\{}%]++)"
)
# \openin / \read open file handles by stream number; subsequent \read can
# slurp contents. The register slot can be either a digit (TeX-level) or a
# control-sequence name (LaTeX `\newread`-allocated), so we accept either
# between the keyword and the `=`.
_OPENIN = re.compile(
    r"\\openin\s*+(?:\\[A-Za-z]++|\d++)?\s*+(?:=\s*+)?([^\s\\{}%]++)"
)
# \csname input\endcsname-style expansion. We do NOT try to evaluate the
# expansion; we flag any \csname whose body trims to a known include macro
# name as suspicious. False positives are acceptable -- attackers can use
# benign filenames if they want to, but they cannot bypass the sandbox.
_CSNAME_INCLUDE = re.compile(
    r"\\csname\s*+([A-Za-z]++)\s*+\\endcsname"
)
_CSNAME_TARGETS = {
    "input", "include", "subfile", "subfileinclude",
    "import", "subimport", "InputIfFileExists",
    "openin", "read",
}
# Catcode-12-ifying the backslash, then re-redefining \input. We flag any
# \catcode redefinition that targets `\\` (92) or `{` (123) / `}` (125), which
# are the precursors to most catcode evasion tricks.
_CATCODE_REDEFINE = re.compile(
    r"\\catcode\s*+`?\\?\\?[\\{}]\s*+(?:=\s*+)?\d"
)


# Files latexdiff never opens: figures, documents, archives, fonts, build
# output. They are left out of the project instead of counting against the
# caps. Plus macOS zip clutter.
_SKIP_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "bmp", "tif", "tiff", "webp", "ico", "heic",
    "svg", "eps", "ps", "pdf", "emf", "wmf",
    "dvi", "xdv", "synctex", "gz", "tgz", "bz2", "xz", "7z", "rar", "tar",
    "mp3", "mp4", "mov", "avi", "wav", "m4a",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp",
    "ttf", "otf", "pfb", "afm", "tfm", "vf", "woff", "woff2",
    "exe", "dll", "so", "dylib", "jar", "class", "pyc", "mat", "fig", "pkl", "npy",
    # Bibliography databases: latexdiff --flatten replaces
    # \bibliography only with the .bbl file and never opens a .bib (latexdiff
    # 1.3.2, lines 1719-1725), so a large .bib no longer rejects the project.
    "bib",
}


def is_skipped_file(name):
    """True for project files latexdiff never reads (see _SKIP_EXTENSIONS)."""
    base = posixpath.basename(name)
    if name.startswith("__MACOSX/") or "/__MACOSX/" in name or base == ".DS_Store":
        return True
    ext = base.rsplit(".", 1)[-1].lower() if "." in base else ""
    if ext == "gz" and base.lower().endswith(".synctex.gz"):
        return True
    return ext in _SKIP_EXTENSIONS


# Directives latexdiff --flatten follows (plus the rarer input-like ones, to
# err on the side of scanning). \import / \subimport take {dir}{file}.
_FLATTEN_COMMANDS = (_ONE_ARG_COMMANDS - {"includegraphics", "bibliography", "addbibresource"}) \
    | _TWO_ARG_COMMANDS


def _include_args(text, strict, where=""):
    """Yield (command, args, bare) for each include-like command in `text`.
    `args` are the braced arguments; `bare` is a no-brace name (\\input foo).
    Each command's options and arguments are read once, up to MAX_ARG_CHARS.
    strict: refuse an option list or argument that is longer or never closed;
    otherwise skip that command."""
    for m in _INCLUDE_COMMAND.finditer(text):
        command = m.group(1)
        i = _SPACES.match(text, m.end()).end()
        if text.startswith("*", i):
            i = _SPACES.match(text, i + 1).end()
        if text.startswith("[", i):
            j = text.find("]", i + 1, i + 2 + MAX_ARG_CHARS)
            if j < 0:
                if strict:
                    raise MultiFileError(f"\\{command} options too long or not closed{where}")
                continue
            i = _SPACES.match(text, j + 1).end()
        args = []
        for _ in range(2 if command in _TWO_ARG_COMMANDS else 1):
            if not text.startswith("{", i):
                break
            j = text.find("}", i + 1, i + 2 + MAX_ARG_CHARS)
            if j < 0:
                if strict:
                    raise MultiFileError(f"\\{command} argument too long or not closed{where}")
                break
            args.append(text[i + 1:j])
            i = _SPACES.match(text, j + 1).end()
        bare = None
        if not args:
            b = _BARE_NAME.match(text, i)
            bare = b.group(0) if b else None
        yield command, args, bare


def files_latexdiff_reads(files, main):
    """The project files latexdiff --flatten can open, starting from `main`:
    main itself, everything it inputs (recursively, with or without .tex),
    and main's .bbl. These are the files the content scan must check; class
    and style files, figures and unreferenced files are never read
    (so a bundled IEEEtran.cls or acmart.cls is not scanned)."""
    seen = set()
    todo = [main]
    while todo:
        name = todo.pop()
        if name in seen or name not in files:
            continue
        seen.add(name)
        base_dir = posixpath.dirname(main)
        for command, args, bare in _include_args(files[name], strict=False):
            if command not in _FLATTEN_COMMANDS:
                continue
            if command in _TWO_ARG_COMMANDS:
                if len(args) < 2:
                    continue
                targets = [posixpath.join(args[0].strip(), args[1].strip())]
            else:
                targets = [t.strip() for t in (args[0] if args else bare or "").split(",")]
            for t in targets:
                if not t:
                    continue
                for cand in (t, t + ".tex"):
                    for rel in (cand, posixpath.join(base_dir, cand)):
                        rel = posixpath.normpath(rel)
                        if rel in files and rel not in seen:
                            todo.append(rel)
    bbl = posixpath.splitext(main)[0] + ".bbl"
    if bbl in files:
        seen.add(bbl)
    return seen


class MultiFileError(Exception):
    """Raised by every guard in this module. app.py maps to a 400 with
    `failure_category=multifile_rejected`."""


def safe_member(name):
    """Validate a project-relative path we are about to WRITE.
    Same rules used for JSON keys and zip entry names.
    """
    if not isinstance(name, str) or not name or len(name) > MAX_PATH_LEN:
        raise MultiFileError(f"invalid file name: {name!r}")
    if "\x00" in name or "\\" in name:
        raise MultiFileError(f"illegal characters in file name: {name!r}")
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        raise MultiFileError(f"absolute paths are not allowed: {name!r}")
    norm = posixpath.normpath(name)
    if norm.startswith("..") or "/../" in norm or norm == "..":
        raise MultiFileError(f"path traversal is not allowed: {name!r}")
    if norm.count("/") > MAX_PATH_DEPTH:
        raise MultiFileError(f"path too deeply nested ({norm.count('/')}>{MAX_PATH_DEPTH}): {name!r}")
    return norm


def _scan_content_paths(content, *, filename=None):
    """Best-effort: reject documents whose include directives reference
    traversal/absolute paths. NOT a security guarantee -- see module docstring.
    """
    where = f" in {filename!r}" if filename else ""

    def _check(p):
        p = p.strip()
        if not p:
            return
        if p.startswith("/") or re.match(r"^[A-Za-z]:", p) or "\\" in p:
            raise MultiFileError(f"unsafe include path{where}: {p!r}")
        if ".." in posixpath.normpath(p).split("/"):
            raise MultiFileError(f"include path escapes project{where}: {p!r}")

    for _command, args, _bare in _include_args(content, strict=True, where=where):
        for arg in args:
            for part in arg.split(","):
                _check(part)
    for m in _NOBRACE_INPUT.finditer(content):
        _check(m.group(1))
    for m in _OPENIN.finditer(content):
        _check(m.group(1))

    # catcode/csname tricks: refuse to even attempt these. The sandbox would
    # contain them anyway, but flagging at the content layer gives a clean
    # 400 instead of an opaque sandbox error.
    for m in _CSNAME_INCLUDE.finditer(content):
        if m.group(1).strip() in _CSNAME_TARGETS:
            raise MultiFileError(
                f"\\csname expansion of include macro is not allowed{where}")
    if _CATCODE_REDEFINE.search(content):
        raise MultiFileError(
            f"\\catcode redefinition of escape/brace characters is not allowed{where}")


def write_project(files, main, root):
    """Materialize {path: content} under `root`, return abspath of `main`."""
    if not isinstance(files, dict) or not files:
        raise MultiFileError("files must be a non-empty object")
    if len(files) > MAX_FILES:
        raise MultiFileError(f"too many files (>{MAX_FILES})")
    if not isinstance(main, str) or main not in files:
        raise MultiFileError("`main` must name one of the provided files")

    total = 0
    root_abs = os.path.realpath(root)
    os.makedirs(root_abs, exist_ok=True)
    read_by_latexdiff = files_latexdiff_reads(files, main)
    for name, content in files.items():
        rel = safe_member(name)
        if not isinstance(content, str):
            raise MultiFileError(f"content for {name!r} must be a string")
        b = len(content.encode("utf-8"))
        if b > MAX_FILE_BYTES:
            raise MultiFileError(f"{name!r} exceeds {MAX_FILE_BYTES // 1024}KB")
        total += b
        if total > MAX_TOTAL_BYTES:
            raise MultiFileError(f"project exceeds {MAX_TOTAL_BYTES // 1024}KB total")
        if name in read_by_latexdiff:
            _scan_content_paths(content, filename=name)
        dest = os.path.realpath(os.path.join(root_abs, rel))
        if dest != root_abs and not dest.startswith(root_abs + os.sep):
            raise MultiFileError(f"resolved path escapes project root: {name!r}")
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w", encoding="utf-8") as f:
            f.write(content)

    return os.path.realpath(os.path.join(root_abs, safe_member(main)))


# --- main-file ranking -----------------------------------------------------
#
# Returns a list of candidates with score + reasons. Never silently picks.
# Caller (app.py) returns the full ranking to the client; the client either
# accepts the top pick or lets the user choose.

# Bounded, so "\\documentclass[" repeated cannot make each match run to the end.
_DOCUMENTCLASS = re.compile(
    r"(?<!\\%)\\documentclass\b(?:\s*+\[[^\]]{0,2048}+\])?\s*+\{([^}]{1,256}+)\}")
_BEGIN_DOC = re.compile(r"\\begin\s*+\{document\}")
_END_DOC = re.compile(r"\\end\s*+\{document\}")


def rank_main_candidates(files):
    """Rank candidate main files among a {path: content} project.

    Heuristics (additive scoring; reasons returned per candidate):
      +50 contains \\documentclass{...}
      +20 contains \\begin{document}        (real top-level, not a fragment)
      +20 contains \\end{document}
      +10 located at the project root (no '/')
       +5 filename is "main.tex" / "thesis.tex" / "paper.tex" / "manuscript.tex"
       +3 filename is "<projectroot>.tex"  (rare but common in arXiv tarballs)
       +2 size in [2KB, 50KB] range (typical main file, not a chapter stub)
       -10 located deep (>2 dirs)
       -20 path looks like a chapter / section dir (chapters/, sections/, parts/)

    Returns: list[dict] sorted by score desc, each:
      {"path": str, "score": int, "reasons": [str, ...], "has_documentclass": bool,
       "has_begin_document": bool, "size": int}
    Empty list if no file has \\documentclass.
    """
    if not isinstance(files, dict):
        raise MultiFileError("files must be a dict")

    BORING_DIRS = ("chapters/", "sections/", "parts/", "frontmatter/", "backmatter/")
    PREFERRED_NAMES = {"main.tex", "thesis.tex", "paper.tex", "manuscript.tex",
                       "ms.tex", "article.tex", "root.tex"}

    candidates = []
    for path, content in files.items():
        if not isinstance(content, str):
            continue
        # Only a .tex (or .ltx) file can be the paper. Class and
        # package sources such as elsarticle.dtx also contain \documentclass,
        # \begin{document} and \end{document} and used to win on name order.
        if not path.lower().endswith((".tex", ".ltx")):
            continue
        if not _DOCUMENTCLASS.search(content):
            continue
        score = 50
        reasons = ["has \\documentclass"]
        has_begin = bool(_BEGIN_DOC.search(content))
        has_end = bool(_END_DOC.search(content))
        if has_begin:
            score += 20
            reasons.append("has \\begin{document}")
        if has_end:
            score += 20
            reasons.append("has \\end{document}")

        depth = path.count("/")
        if depth == 0:
            score += 10
            reasons.append("at project root")
        elif depth > 2:
            score -= 10
            reasons.append(f"deeply nested (depth={depth})")

        base = posixpath.basename(path).lower()
        if base in PREFERRED_NAMES:
            score += 5
            reasons.append(f"conventional filename ({base})")

        for boring in BORING_DIRS:
            if path.lower().startswith(boring):
                score -= 20
                reasons.append(f"in {boring} (typically a chapter file)")
                break

        size = len(content.encode("utf-8"))
        if 2 * 1024 <= size <= 50 * 1024:
            score += 2
            reasons.append("size in typical-main range")

        candidates.append({
            "path": path,
            "score": score,
            "reasons": reasons,
            "has_documentclass": True,
            "has_begin_document": has_begin,
            "size": size,
        })

    candidates.sort(key=lambda c: (-c["score"], c["path"]))
    return candidates
