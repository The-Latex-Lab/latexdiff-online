# Security

## Reporting

Email **help@thelatexlab.com** with "Security" in the subject. Don't open a public issue. You can also use GitHub's private vulnerability reporting on this repo.

Send what you found, how to reproduce it, and what someone could do with it. We'll confirm we got it, tell you what we're doing about it, and credit you in the fix if you want.

Test against your own copy (see README). Don't point scanners or heavy traffic at our website or our service. We'll ignore reports that are only scanner output.

## Known and accepted

- The container runs as root; latexdiff itself runs as `nobody` inside bubblewrap. Because of that, `RLIMIT_NPROC` does not bind (see T7).
- The rate limit (10 diffs a minute per address) is kept in memory, per instance. Put your own proxy or WAF in front for a shared limit.
- Someone with many addresses can keep a small instance busy. Cap the number of instances so this can slow the service but not raise your bill.

# Security model

## 1. Threat model

The attacker controls the contents of one or two LaTeX projects uploaded as JSON
or as a `.zip`. The attack goal is to make the server read (or write) files
outside the per-request project directory and leak the content into the diff
response. We are not modelling host compromise: the platform's own isolation
(on Cloud Run, the gen2 execution environment) handles that boundary.

| # | Attacker capability | Defence |
|---|---|---|
| T1 | Submit a `.tex` document containing include directives (`\input`, `\include`, `\InputIfFileExists`, `\openin`, `\import`, `\subfile`, `\subimport`, `\subfileinclude`) pointing to host paths | (a) content-scan regex rejects unsafe paths before write (`multifile.py`); (b) latexdiff runs inside bwrap with only the project dir bound — host paths resolve to nothing |
| T2 | Use TeX syntax variants the regex misses: no-brace `\input foo`, catcode redefinition, `\csname input\endcsname`, macro-expanded paths | bwrap is the final boundary; the regex sieve is best-effort and the test suite enumerates known variants |
| T3 | Submit a project key (JSON) or zip entry whose normalized path escapes the project root (`../`, absolute, backslash, NUL, drive letter) | `safe_member()` rejects pre-write; final realpath confined to project root; zip-slip checked per archive entry |
| T4 | Symlink inside a zip pointing at `/etc/passwd` | Zip entries flagged as symlinks are rejected outright at extract time |
| T5 | Zip bomb (small archive, huge decompressed payload) | Per-entry decompressed size cap; total decompressed budget; compression-ratio cap; file-count cap; nesting-depth cap; streaming extract with running total |
| T6 | Recursive `\input` / pathological flatten output / a diff that needs huge memory | Diff output goes to a file capped by `RLIMIT_FSIZE` and is refused over 3 MB; warnings are drained, only their last 64 KB kept; `RLIMIT_AS` 224 MiB per latexdiff run (two runs fit a 512 MiB instance; single-file mode has the same memory and output limits); CPU rlimit; wall-time timeout |
| T7 | Fork bomb / subprocess sprawl from inside latexdiff | latexdiff never starts programs named in the input; bwrap `--unshare-pid`. `RLIMIT_NPROC` does not bind while the container runs as root |
| T8 | Network exfiltration from inside latexdiff | bwrap `--unshare-net` (no network namespace) |
| T9 | Env-var read (`/proc/self/environ`, `/proc/1/environ`) | bwrap is started with only `PATH` in its environment, because bwrap itself is process 1 inside the sandbox and its `/proc/1/environ` is readable there; `--clearenv` leaves latexdiff only `PATH` and `HOME`. The scanner also refuses starred and two-argument forms (`\verbatiminput*`, `\inputfrom{dir}{file}`), which latexdiff reads |
| T10 | Zip CPU amplification (a huge "figure" in a small zip) | Entries latexdiff never reads are not decompressed at all (no `testzip()`); kept entries are CRC-checked as they are read |

## 2. Why the platform's isolation alone is not enough

The platform (gVisor, a microVM or plain Docker) protects the host from the container. It does not protect the container
from itself. Many platforms (Cloud Run among them) run the container as root by default, with one shared
filesystem view. A successful `\input{/proc/self/environ}` inside `latexdiff
--flatten` would paste the server's environment variables into the diff response — that read is an
ordinary `open()` call the platform permits.

We therefore add an **inner** boundary (bwrap) that filesystem-scopes the
latexdiff process to a temp dir, drops it to UID 65534 (`nobody`), denies the
network namespace, clears env vars before exec, and applies rlimits. The platform
stays as the outer boundary. Defence in depth, not duplication.

Content-level regex guards in `multifile.py` are a third layer: they catch the
common cases pre-write so a clean 400 (not a sandboxed-EACCES error) is
returned for obvious traversal — better UX, no security guarantee.

## 3. Sandbox tech: bubblewrap (`bwrap`)

The exact invocation lives in `sandbox.py`. Salient flags:

| Flag | Why |
|---|---|
| `--unshare-all` | New user/PID/net/IPC/UTS/cgroup namespaces |
| `--die-with-parent` | If the Python parent dies, the sandbox is reaped |
| `--new-session` | Detach controlling TTY |
| `--ro-bind /usr` / `/lib` / `/lib64` / `/etc/alternatives` | latexdiff + Perl libs read-only |
| `--proc /proc` / `--dev /dev` | Sandboxed proc/dev (so `/proc/self/environ` is the sandbox's, not the parent's) |
| `--tmpfs /tmp` | Writable scratch, isolated |
| `--bind <project> /work --chdir /work` | The only writable host-backed path; the project dir |
| `--clearenv` + `--setenv PATH /usr/bin:/bin` + `--setenv HOME /tmp` | No inherited env reaches latexdiff |
| `--uid 65534 --gid 65534` | Run as `nobody` even though the container is root |
| `--cap-drop ALL` | No Linux capabilities |

Per-run limits, set by `prlimit` just before latexdiff starts (so no Python runs between fork and exec):

| Limit | Value | Why |
|---|---|---|
| `RLIMIT_CPU` | 15 s (multi-file), 30 s (single-file) | Catches CPU bombs that aren't time bombs |
| `RLIMIT_AS` | 224 MiB | Two runs fit a 512 MiB instance; real papers need 15 to 25 MiB |
| `RLIMIT_FSIZE` | 5 MB | Caps any single file write inside `/work` |
| `RLIMIT_NPROC` | 32 | No fork sprawl |
| `RLIMIT_NOFILE` | 64 | Limits open-file abuse |

Stdout goes to a temporary file capped by `RLIMIT_FSIZE`; output over 3 MB is
refused. Only the last 64 KB of warnings are kept.

## 4. Proof-of-containment test

The CI suite (`qa/tests/security/proof-bwrap-contains/`) runs the same
traversal payload **twice**:

- Run A: `latexdiff --flatten` directly, no sandbox → MUST leak the planted
  marker into stdout. If Run A stops leaking, the test fails — the assertion
  guarantees the test is exercising a real attack, not a tautology.
- Run B: `latexdiff --flatten` via the bwrap wrapper in `sandbox.py` → MUST
  NOT contain the marker.

This is the load-bearing test. Any change that breaks the sandbox surfaces here.

## 5. Operational rules

- `ENABLE_MULTIFILE` defaults to `0`; set it to `1` to accept projects.
- The single-file endpoint is unchanged and untouched by the multi-file work.
- Any change to `sandbox.py`, the Dockerfile bwrap install, or the bwrap
  invocation requires re-running the proof-of-containment test in CI before
  merge. Treat it like a crypto primitive — do not edit casually.
- If a future Cloud Run runtime change breaks unprivileged user namespaces,
  the `/api/diff` multi-file branch must hard-fail (no silent fallback).
  `sandbox.py` raises `SandboxUnavailable` and `app.py` returns a categorized
  500 that monitoring can alert on.
