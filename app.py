# SPDX-License-Identifier: Apache-2.0
import json
import logging
import os
import posixpath
import re
import signal
import subprocess
import tempfile
import time
import uuid

from flask import Flask, g, jsonify, request
from flask_compress import Compress
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.middleware.proxy_fix import ProxyFix

from sandbox import LATEXDIFF, SandboxOutputTooLarge, run_limited

app = Flask(__name__)

# Single-file JSON: 500 KB per field + envelope fits in ~1.3MB.
# Multi-file zip: two 5MB zips + multipart overhead -> 12MB hard ceiling.
# Per-field / per-zip / per-file caps (below) are the real defence; this is
# the request-level last-resort cap.
app.config["MAX_CONTENT_LENGTH"] = 12 * 1024 * 1024  # 12MB

# --- client IP behind a proxy -----------------------------------------------
# Trust model: TRUSTED_PROXY_HOPS proxies (default 1, e.g. Cloud Run's front
# end, GFE). GFE appends the connecting client's IP as the FINAL X-Forwarded-For entry;
# any client-supplied XFF values appear to the LEFT and are spoofable.
# ProxyFix(x_for=1) sets request.remote_addr to that final, trustworthy entry,
# so the rate limiter keys on the GFE-observed IP, which the client cannot
# forge. If a custom HTTPS LB / CDN is later added in front, bump x_for to the
# number of trusted hops (TRUSTED_PROXY_HOPS; 0 when nothing sits in front).
_hops = int(os.environ.get("TRUSTED_PROXY_HOPS", "1"))
if _hops > 0:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=_hops, x_proto=_hops)

Compress(app)

# Web pages on other sites may call the API only when ALLOWED_ORIGINS lists
# them (comma-separated). Unset: no cross-site browser calls at all.
allowed_origins = os.environ.get("ALLOWED_ORIGINS", "").split(",")
allowed_origins = [o.strip() for o in allowed_origins if o.strip()]
if allowed_origins:
    CORS(app, origins=allowed_origins, methods=["GET", "POST", "OPTIONS"],
         allow_headers=["Content-Type"], max_age=3600)

# key on the ProxyFix-corrected remote_addr (no longer trusts raw XFF[0])
limiter = Limiter(key_func=get_remote_address, app=app, default_limits=[])

logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("latexdiff-api")

MAX_FIELD_SIZE = 500 * 1024  # 500KB per field
SUBPROCESS_TIMEOUT = 30

VALID_OPTIONS = {
    "type": {"UNDERLINE", "CFONT", "CTRADITIONAL", "CHANGEBAR", "BOLD", "PDFCOMMENT"},
    # FONTSTRIKE is a --type (marking style), not a --subtype: passed as a
    # subtype it leaves \DIFaddbegin etc. undefined and the diff does not
    # compile.
    "subtype": {"COLOR", "DVIPSCOL", "SAFE"},
    "floattype": {"FLOATSAFE", "IDENTICAL", "TRADITIONALSAFE"},
    "math_markup": {"off", "coarse", "fine", "whole"},
}
OPTION_DEFAULTS = {
    "type": "UNDERLINE", "subtype": "COLOR",
    "floattype": "IDENTICAL", "math_markup": "coarse",
}

_latexdiff_version = None


# --- observability ----------------------------------------------------------
@app.before_request
def _start_timer():
    g.request_id = uuid.uuid4().hex[:16]
    g.start = time.monotonic()


@app.after_request
def _add_request_id(resp):
    rid = getattr(g, "request_id", None)
    if rid:
        resp.headers["X-Request-ID"] = rid
    return resp


def emit(event, **fields):
    """One structured JSON log line. Cloud Logging indexes the fields, so
    every entry is queryable (failure_category, ms, ip, template_class...)."""
    entry = {
        "ts": round(time.time(), 3),
        "request_id": getattr(g, "request_id", None),
        "event": event,
        "ip": get_remote_address(),
        "origin": request.headers.get("Origin"),
    }
    entry.update({k: v for k, v in fields.items() if v is not None})
    logger.info(json.dumps(entry, ensure_ascii=False))


def fail(category, http_status, message, **extra):
    """Categorized failure: structured log + uniform JSON body."""
    ms = round((time.monotonic() - getattr(g, "start", time.monotonic())) * 1000)
    emit("diff_failed", failure_category=category, http_status=http_status,
         processing_time_ms=ms, error=str(message)[:500], **extra)
    body = {"success": False, "error": message, "failure_category": category,
            "request_id": getattr(g, "request_id", None), "processing_time_ms": ms}
    if extra.get("error_code"):
        body["error_code"] = extra["error_code"]
    return jsonify(body), http_status


def run_latexdiff(args, timeout=SUBPROCESS_TIMEOUT):
    """Single-file latexdiff (no --flatten, so it reads only the two texts)
    under the same memory and output limits as the sandbox. Output is decoded
    as UTF-8 with errors='replace', never with the container locale."""
    return run_limited([LATEXDIFF] + args, timeout, cpu_seconds=timeout)


def get_latexdiff_version():
    global _latexdiff_version
    if _latexdiff_version is None:
        try:
            r = run_latexdiff(["--version"], timeout=5)
            _latexdiff_version = (r.stdout + r.stderr).strip() or "unknown"
        except Exception:
            _latexdiff_version = "unavailable"
    return _latexdiff_version


def ensure_diff_black_color(diff_tex):
    """Define uppercase BLACK in latexdiff's COLOR preamble.

    latexdiff defines RED/BLUE uppercase so \\color{red}/\\color{blue} survive
    \\MakeUppercase in running heads, but omits BLACK -- which \\DIFaddend /
    \\DIFdelend reset to. When diff markup lands in a title/author/section that
    the class uppercases for a running head, \\color{black} -> \\color{BLACK}
    is undefined and the build fails. Add the missing definition next to the
    ones latexdiff already emits. Engine- and (color|xcolor)-agnostic."""
    if "\\definecolor{BLACK}" in diff_tex:
        return diff_tex
    patched, n = re.subn(
        r"(\\definecolor\{BLUE\}\{[^{}]*\}\{[^{}]*\})",
        r"\g<1>\\definecolor{BLACK}{rgb}{0,0,0}",
        diff_tex, count=1,
    )
    return patched if n else diff_tex


def build_cmd(opts, old_path, new_path):
    return [
        # Both texts are always written as UTF-8 (diff() below), so latexdiff
        # must read them as UTF-8 rather than follow the document's inputenc
        # option: names Perl does not know (ansinew) crashed it.
        "--encoding=utf8",
        f"--type={opts['type']}", f"--subtype={opts['subtype']}",
        f"--floattype={opts['floattype']}", f"--math-markup={opts['math_markup']}",
        old_path, new_path,
    ]


def latexdiff_with_retries(args):
    """Run latexdiff, with the graphics/float-conflict self-heal.

    Returns (result, retried_graphics)."""
    result = run_latexdiff(args)
    retried = False
    # latexdiff aborts when its graphics markup collides with float styles that
    # define \DIFaddbeginFL via \DIFaddbegin (e.g. default floattype IDENTICAL)
    # for any \includegraphics document. Retry with graphics markup disabled:
    # image changes still render as ordinary add/del; text/float diff unchanged.
    if result.returncode != 0 and \
       "Cannot combine graphics markup with float styles" in (result.stderr or ""):
        result = run_latexdiff(args + ["--graphics-markup=none"])
        retried = True
    return result, retried


# latexdiff refusals the user can fix themselves, in plain words.
# Matched on latexdiff 1.3.2's own messages; anything else keeps the
# generic text and the raw stderr.
_LATEXDIFF_ERRORS = (
    ("preamble_mismatch",
     re.compile(r"Either both texts must have preamble or neither"),
     "One text is a complete document (it has \\documentclass and "
     "\\begin{document}) and the other is not. Paste both as complete "
     "documents, or both as body text only."),
    ("too_complex",
     re.compile(r"Out of memory"),
     "These two versions need more memory to compare than the server allows. "
     "Try comparing a smaller part, such as one chapter or section at a time."),
    ("document_env_unpaired",
     re.compile(r"(?:begin|end)\\*\{document\\*\}[^\n]{0,300}?(?:not in the correct order|"
                r"not present as a pair|present but not)"),
     "One of the texts has \\begin{document} without \\end{document}, or the "
     "other way round. Paste each file complete, from \\documentclass to "
     "\\end{document}."),
)


# Bounded, so "\\documentclass[" repeated cannot make each match run to the end.
_DOC_CLASS = re.compile(r"\\documentclass(?:\[[^\]]{0,2048}+\])?\{([^}]{1,256}+)\}")


# latexdiff's own rule (1.3.2, splitdoc): the first \begin{document} on a line
# with no "%" before it must be followed by a \end{document} on a line with no
# "%" before it; a \end{document} without a \begin{document} also fails. A text
# with neither is a body-only text, which is fine. Checked here first so the
# message can say WHICH version is incomplete.
_DOC_BEGIN = "\\begin{document}"
_DOC_END = "\\end{document}"


def _doc_env_positions(tex, word):
    """Positions of `word`, split into (uncommented, commented)."""
    live, commented, start = [], [], 0
    # Each line is scanned once, however many times `word` appears on it.
    line_end, percent = -1, -1
    while True:
        i = tex.find(word, start)
        if i < 0:
            return live, commented
        if i > line_end:
            line_start = tex.rfind("\n", max(line_end, 0), i) + 1
            line_end = tex.find("\n", i)
            if line_end < 0:
                line_end = len(tex)
            percent = tex.find("%", line_start, line_end)
        (commented if 0 <= percent < i else live).append(i)
        start = i + 1


def document_env_problem(tex):
    """None, or (code, counts) with code 'end_missing' or 'begin_missing'."""
    b_live, b_com = _doc_env_positions(tex, _DOC_BEGIN)
    e_live, e_com = _doc_env_positions(tex, _DOC_END)
    counts = {"begin": len(b_live), "begin_commented": len(b_com),
              "end": len(e_live), "end_commented": len(e_com)}
    if b_live:
        if not any(e > b_live[0] for e in e_live):
            return "end_missing", counts
        return None
    if e_live:
        return "begin_missing", counts
    return None


def document_env_message(problems):
    """Plain message naming the incomplete version(s)."""
    parts = []
    for name, (code, counts) in problems:
        if code == "end_missing":
            text = (f"Your {name} version has \\begin{{document}} but no \\end{{document}} "
                    "after it, so it looks cut off. Paste the whole file, down to \\end{document}.")
            if counts["end_commented"]:
                text += " A \\end{document} that comes after a % on its line is a comment and does not count."
        else:
            text = (f"Your {name} version has \\end{{document}} but no \\begin{{document}} "
                    "before it. Paste the whole file, from \\documentclass to \\end{document}.")
            if counts["begin_commented"]:
                text += " A \\begin{document} that comes after a % on its line is a comment and does not count."
        parts.append(text)
    return " ".join(parts)


# latexdiff stopped by the CPU limit (SIGXCPU) or killed for memory (SIGKILL)
# gets the same advice as perl running out of memory. Run directly it shows as
# a negative return code; inside bwrap as 128 plus the signal number.
_STOPPED_BY_LIMIT = (-signal.SIGXCPU, -signal.SIGKILL,
                     128 + signal.SIGXCPU, 128 + signal.SIGKILL)


def explain_latexdiff_error(stderr, returncode=None):
    if returncode in _STOPPED_BY_LIMIT:
        return next((c, m) for c, _, m in _LATEXDIFF_ERRORS if c == "too_complex")
    for code, rx, message in _LATEXDIFF_ERRORS:
        if rx.search(stderr or ""):
            return code, message
    return "latexdiff_failed", "latexdiff returned non-zero exit code"


def respond_for_result(result, sizes, retried, extra_meta=None, response_extra=None):
    """extra_meta -> log fields only. response_extra -> merged into the JSON body
    too (so callers like diff_multifile can surface ranking / main / file_count
    to the client without poking respond_for_result)."""
    ms = round((time.monotonic() - g.start) * 1000)
    if result.returncode == 0:
        diff_tex = ensure_diff_black_color(result.stdout)
        emit("diff_ok", processing_time_ms=ms, input_sizes=sizes,
             diff_bytes=len(diff_tex), graphics_retry=retried or None,
             **(extra_meta or {}))
        body = {"success": True, "diff_tex": diff_tex,
                "latexdiff_version": get_latexdiff_version(),
                "processing_time_ms": ms,
                "request_id": g.request_id}
        if response_extra:
            body.update(response_extra)
        return jsonify(body)
    stderr = (result.stderr or "").strip()
    error_code, message = explain_latexdiff_error(stderr, result.returncode)
    emit("diff_failed", failure_category="latexdiff_error", http_status=422,
         processing_time_ms=ms, input_sizes=sizes, latexdiff_stderr=stderr[:500],
         error_code=error_code, **(extra_meta or {}))
    body = {"success": False, "error": message, "error_code": error_code,
            "failure_category": "latexdiff_error", "stderr": stderr[:2000],
            "request_id": g.request_id, "processing_time_ms": ms}
    if response_extra:
        body.update(response_extra)
    return jsonify(body), 422


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "latexdiff_version": get_latexdiff_version()})


@app.route("/api/diff", methods=["POST"])
@limiter.limit("10/minute")
def diff():
    # Three accepted shapes:
    #   1. application/json + {old_tex,new_tex}          -- single-file (prod)
    #   2. application/json + {old_files,new_files,...}  -- multi-file JSON
    #   3. multipart/form-data + old_zip + new_zip       -- multi-file zip
    # Multi-file paths are gated by ENABLE_MULTIFILE.
    ctype = (request.content_type or "").lower()
    if ctype.startswith("multipart/form-data"):
        if os.environ.get("ENABLE_MULTIFILE") != "1":
            return fail("multifile_disabled", 400,
                        "Multi-file projects are not enabled on this endpoint yet.")
        return diff_multifile_zip()

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return fail("invalid_json", 400, "Request must be valid JSON")

    if "files" in data or "old_files" in data:
        data.pop("_skipped", None)  # internal (zip path only); never from the client
        if os.environ.get("ENABLE_MULTIFILE") != "1":
            return fail("multifile_disabled", 400,
                        "Multi-file projects are not enabled on this endpoint yet.")
        return diff_multifile(data, mode="multifile-json")

    old_tex = data.get("old_tex", "")
    new_tex = data.get("new_tex", "")
    if not isinstance(old_tex, str) or not isinstance(new_tex, str):
        return fail("invalid_input", 400, "old_tex and new_tex must be strings")
    if not old_tex or not new_tex:
        return fail("empty_input", 400, "Both old_tex and new_tex are required")
    sizes = {"old": len(old_tex), "new": len(new_tex)}
    if len(old_tex) > MAX_FIELD_SIZE or len(new_tex) > MAX_FIELD_SIZE:
        return fail("too_large", 413, f"Each input must be under {MAX_FIELD_SIZE // 1024}KB",
                    input_sizes=sizes)

    options = data.get("options") if isinstance(data.get("options"), dict) else {}
    opts = {}
    for key, valid in VALID_OPTIONS.items():
        value = options.get(key, OPTION_DEFAULTS[key])
        if value not in valid:
            return fail("invalid_option", 400,
                        f"Invalid value '{value}' for option '{key}'. Valid: {sorted(valid)}")
        opts[key] = value

    # document class, logged so failures can be grouped by template
    m = _DOC_CLASS.search(old_tex)
    doc_class = m.group(1) if m else "unknown"

    problems = [(name, p) for name, p in (("original", document_env_problem(old_tex)),
                                          ("revised", document_env_problem(new_tex))) if p]
    if problems:
        return fail("latexdiff_error", 422, document_env_message(problems),
                    error_code="document_env_unpaired", input_sizes=sizes,
                    doc_class=doc_class, mode="single",
                    document_env={name: dict(code=p[0], **p[1]) for name, p in problems})

    try:
        with tempfile.TemporaryDirectory() as tmp:
            op, np = os.path.join(tmp, "old.tex"), os.path.join(tmp, "new.tex")
            open(op, "w", encoding="utf-8").write(old_tex)
            open(np, "w", encoding="utf-8").write(new_tex)
            result, retried = latexdiff_with_retries(build_cmd(opts, op, np))
            return respond_for_result(result, sizes, retried,
                                      {"mode": "single", "doc_class": doc_class},
                                      response_extra={"mode": "single"})
    except subprocess.TimeoutExpired:
        return fail("timeout", 504, f"Processing timed out ({SUBPROCESS_TIMEOUT}s limit)",
                    input_sizes=sizes, doc_class=doc_class)
    except SandboxOutputTooLarge as e:
        return fail("output_too_large", 422, str(e), input_sizes=sizes, doc_class=doc_class)
    except Exception as e:  # noqa: BLE001
        return fail("internal", 500, "Internal server error", detail=str(e)[:300])


def _parse_options_blob(options):
    """Validate an options dict against VALID_OPTIONS / OPTION_DEFAULTS.
    Returns (opts, error_response_or_None)."""
    if options is None:
        options = {}
    if not isinstance(options, dict):
        return None, fail("invalid_option", 400, "options must be a JSON object")
    opts = {}
    for key, valid in VALID_OPTIONS.items():
        value = options.get(key, OPTION_DEFAULTS[key])
        if value not in valid:
            return None, fail("invalid_option", 400,
                              f"Invalid value '{value}' for option '{key}'. "
                              f"Valid: {sorted(valid)}")
        opts[key] = value
    return opts, None


def diff_multifile_zip():
    """multipart/form-data path: two .zip files (old_zip, new_zip) plus
    optional `main_old`, `main_new` text fields and an optional JSON-encoded
    `options` text field. Server unzips via archive.py and dispatches into
    diff_multifile so the JSON path stays the single source of truth."""
    from archive import ArchiveError, extract_zip_bytes  # lazy
    old_blob = request.files.get("old_zip")
    new_blob = request.files.get("new_zip")
    if not old_blob or not new_blob:
        return fail("invalid_input", 400,
                    "multipart requires both `old_zip` and `new_zip` file fields")
    try:
        old_files = extract_zip_bytes(old_blob.read())
        new_files = extract_zip_bytes(new_blob.read())
    except ArchiveError as e:
        return fail("archive_error", 400, str(e), error_code=e.code)

    main_old = request.form.get("main_old") or None
    main_new = request.form.get("main_new") or None
    options_raw = request.form.get("options")
    options = None
    if options_raw:
        try:
            options = json.loads(options_raw)
        except (TypeError, ValueError):
            return fail("invalid_option", 400,
                        "`options` form field must be a JSON-encoded object")

    return diff_multifile({
        "old_files": old_files, "new_files": new_files,
        "main_old": main_old, "main_new": main_new,
        "options": options,
        "_skipped": list(old_files.skipped) + list(new_files.skipped),
    }, mode="multifile-zip")


def diff_multifile(data, *, mode="multifile-json"):
    """Multi-file diff via latexdiff --flatten inside the bwrap sandbox.

    Off unless ENABLE_MULTIFILE=1. The sandbox (sandbox.py) is the
    load-bearing security boundary; the content guards in multifile.py are a
    defence-in-depth sieve that produces friendlier 400s for obvious abuse.
    """
    from multifile import (  # lazy
        MultiFileError, write_project, rank_main_candidates, is_skipped_file)
    from sandbox import (
        SandboxUnavailable, SandboxOutputTooLarge,
        run_sandboxed_latexdiff,
    )
    try:
        old_files = data.get("old_files") or {}
        new_files = data.get("new_files") or {}
        # Figures and other files latexdiff never reads are left out;
        # the zip path has already skipped them without decompressing.
        skipped = list(data.get("_skipped") or [])
        if isinstance(old_files, dict) and isinstance(new_files, dict):
            skipped += [k for k in list(old_files) + list(new_files) if is_skipped_file(k)]
            old_files = {k: v for k, v in old_files.items() if not is_skipped_file(k)}
            new_files = {k: v for k, v in new_files.items() if not is_skipped_file(k)}
        main_old_in = data.get("main_old") or data.get("main")
        main_new_in = data.get("main_new") or data.get("main")
        for side, files in (("old_files", old_files), ("new_files", new_files)):
            if not isinstance(files, dict) or not all(isinstance(v, str) for v in files.values()):
                return fail("invalid_input", 400,
                            f"`{side}` must be an object of file names to text")
        if not all(m is None or isinstance(m, str) for m in (main_old_in, main_new_in)):
            return fail("invalid_input", 400, "`main_old` and `main_new` must be file names")

        # parse options blob (same surface as the single-file path)
        opts, opt_err = _parse_options_blob(data.get("options"))
        if opt_err is not None:
            return opt_err

        # rank candidates -- ALWAYS returned in the response so the client
        # can show alternates even when it specified main_old/main_new.
        old_ranking = rank_main_candidates(old_files) if isinstance(old_files, dict) else []
        new_ranking = rank_main_candidates(new_files) if isinstance(new_files, dict) else []
        main_old_auto = main_old_in is None
        main_new_auto = main_new_in is None
        if main_old_auto:
            if not old_ranking:
                return fail("multifile_rejected", 400,
                            "no file in `old_files` contains \\documentclass")
            main_old = old_ranking[0]["path"]
        else:
            main_old = main_old_in
        if main_new_auto:
            if not new_ranking:
                return fail("multifile_rejected", 400,
                            "no file in `new_files` contains \\documentclass")
            main_new = new_ranking[0]["path"]
        else:
            main_new = main_new_in

        file_count = len(old_files) + len(new_files)
        total_bytes = (sum(len(c.encode("utf-8")) for c in old_files.values())
                       + sum(len(c.encode("utf-8")) for c in new_files.values()))

        with tempfile.TemporaryDirectory() as tmp:
            # Bind ONE root into the sandbox; the two projects live as
            # subdirs of it so latexdiff can read both with one bind.
            os.chmod(tmp, 0o755)
            # Same check as single mode, on the two main files.
            problems = [(name, p) for name, p in (
                ("original", document_env_problem(old_files.get(main_old) or "")),
                ("revised", document_env_problem(new_files.get(main_new) or ""))) if p]
            if problems:
                return fail("latexdiff_error", 422, document_env_message(problems),
                            error_code="document_env_unpaired", mode=mode,
                            document_env={name: dict(code=p[0], **p[1]) for name, p in problems})
            write_project(old_files, main_old, os.path.join(tmp, "old"))
            write_project(new_files, main_new, os.path.join(tmp, "new"))
            old_arg = posixpath.join("old", main_old)
            new_arg = posixpath.join("new", main_new)
            sandbox_args = ["--flatten", "--encoding=utf8",
                            f"--type={opts['type']}", f"--subtype={opts['subtype']}",
                            f"--floattype={opts['floattype']}",
                            f"--math-markup={opts['math_markup']}",
                            old_arg, new_arg]
            result = run_sandboxed_latexdiff(tmp, sandbox_args, SUBPROCESS_TIMEOUT)

            retried = False
            if result.returncode != 0 and \
               "Cannot combine graphics markup with float styles" in (result.stderr or ""):
                result = run_sandboxed_latexdiff(
                    tmp, sandbox_args + ["--graphics-markup=none"], SUBPROCESS_TIMEOUT)
                retried = True

            log_extra = {
                "mode": mode,
                "file_count": file_count,
                "skipped_files": len(skipped) or None,
                "total_bytes": total_bytes,
                "main_detected_old": main_old,
                "main_detected_new": main_new,
                "main_was_auto_detected": main_old_auto or main_new_auto,
            }
            response_extra = {
                "mode": mode,
                "file_count": file_count,
                "skipped_files": len(skipped),
                "total_bytes": total_bytes,
                "main_old": main_old, "main_new": main_new,
                "main_old_auto_detected": main_old_auto,
                "main_new_auto_detected": main_new_auto,
                "main_old_ranking": old_ranking,
                "main_new_ranking": new_ranking,
            }
            return respond_for_result(
                result, {"files": file_count}, retried,
                extra_meta=log_extra, response_extra=response_extra)
    except MultiFileError as e:
        return fail("multifile_rejected", 400, str(e))
    except SandboxUnavailable as e:
        return fail("sandbox_unavailable", 500,
                    "Multi-file sandbox is not available", detail=str(e)[:300])
    except SandboxOutputTooLarge as e:
        return fail("output_too_large", 422, str(e))
    except subprocess.TimeoutExpired:
        return fail("timeout", 504, f"Processing timed out ({SUBPROCESS_TIMEOUT}s limit)")
    except Exception as e:  # noqa: BLE001
        return fail("internal", 500, "Internal server error", detail=str(e)[:300])


@app.errorhandler(413)
def payload_too_large(e):
    emit("diff_failed", failure_category="payload_too_large", http_status=413)
    return jsonify({"success": False, "error": "Request payload too large",
                    "failure_category": "payload_too_large"}), 413


@app.errorhandler(429)
def rate_limited(e):
    # abuse signal: structured so you can alert on rate-limit spikes per IP.
    emit("rate_limited", failure_category="rate_limited", http_status=429)
    return jsonify({"success": False, "error": "Rate limit exceeded. Try again in a minute.",
                    "failure_category": "rate_limited"}), 429


@app.errorhandler(500)
def internal_error(e):
    return jsonify({"success": False, "error": "Internal server error",
                    "failure_category": "internal"}), 500


if __name__ == "__main__":
    # Development only; production runs gunicorn (Dockerfile). The debugger
    # runs code from the browser, so it is never on by default.
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=8080,
            debug=os.environ.get("FLASK_DEBUG") == "1")
