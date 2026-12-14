# Proof-of-containment

This is the load-bearing security test. Runs the same attack payload twice:

- **Run A** — raw `latexdiff --flatten`, no sandbox. MUST leak a planted marker.
  If it doesn't leak, the test fails: it means the test isn't exercising a real
  attack and the "Run B passes" outcome is a tautology.
- **Run B** — `latexdiff --flatten` via `sandbox.py:run_sandboxed_latexdiff`.
  MUST NOT contain the marker.

Run by `qa/run_security_suite.py`. Skipped on environments where bubblewrap
cannot acquire user namespaces (Docker Desktop on macOS, some CI runners) —
the proof MUST run before setting `ENABLE_MULTIFILE=1` in production. Cloud
Run gen2 has been validated to support it (see SECURITY.md §4.2).

The fixture is parametric (built at test time) so the marker is a fresh UUID
on every run. Static fixture files: just this README.
