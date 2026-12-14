# Security fixtures (multi-file)

These exercise the `multifile.py` content sieve + the `sandbox.py` boundary.
Two flavours of fixture live here:

1. **`traversal-*` / `catcode-*` / `csname-*`** — content patterns that must
   either be rejected pre-write by `_scan_content_paths` (clean 400 with
   `failure_category=multifile_rejected`) OR, if the regex misses, be
   harmless when run through the sandbox (no host file content in the diff
   output). Either outcome is acceptable; both must hold.

2. **`proof-bwrap-contains/`** — the load-bearing test. Runs the same
   payload twice: once via raw `latexdiff --flatten` (MUST leak the planted
   marker, proving the attack is real) and once via `run_sandboxed_latexdiff`
   (MUST NOT leak). Driven by `run_security_suite.py`.

Each `traversal-*` directory contains a tiny project:
  - `old/main.tex`, `new/main.tex` — minimal documents
  - `attack.tex` — the file that contains the include directive aimed at a host path
  - `expect.json` — `{ "reject_in_content_scan": true/false, "leak_marker": "..." }`

If `reject_in_content_scan` is true, the content scan in `multifile._scan_content_paths`
must raise `MultiFileError` for `attack.tex` before write. If false, the sandbox is
the only thing standing between the attack and the response — and `leak_marker` must
not appear in the diff output.
