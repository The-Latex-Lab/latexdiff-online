# LaTeXdiff online: compare two LaTeX versions, as a web API

`latexdiff-online` compares two versions of a LaTeX document and returns a `diff.tex` that shows what changed: added text in blue, deleted text in red. Send two `.tex` texts, or two project `.zip` files with `\input` and `\include` files, and get back one file you can compile with pdfLaTeX.

It's the server behind the free [LaTeXdiff online tool](https://thelatexlab.com/latexdiff-online/) at thelatexlab.com. You run your own copy: it needs Docker and nothing else, and it never contacts us.

- **Pinned latexdiff.** latexdiff 1.3.2 from Debian, so output stays the same between builds.
- **Safe with projects from strangers.** Multi-file projects are flattened inside a bubblewrap sandbox with no network, no server files and no server settings, under memory, CPU and output limits. See [SECURITY.md](SECURITY.md).
- **Plain error messages.** Common mistakes (one text without `\end{document}`, a password-protected zip, a project too large to compare) get a message saying what to fix.

## Use it online

No install needed: these free tools on thelatexlab.com run this server.

- [LaTeXdiff online](https://thelatexlab.com/latexdiff-online/): compare two versions of a `.tex` file or project.
- [LaTeX track changes](https://thelatexlab.com/latex-track-changes/): show edits between drafts in the PDF.
- [LaTeX resubmission changes](https://thelatexlab.com/latex-resubmission-changes/): mark what changed for reviewers when you resubmit a paper.

## Run it

```bash
docker build -t latexdiff-online .
docker run --rm --privileged -e ENABLE_MULTIFILE=1 -p 127.0.0.1:8080:8080 latexdiff-online
```

`--privileged` is only needed on Docker Desktop and other hosts that block the user namespaces bubblewrap uses. Single-file diffs work without it; multi-file diffs refuse to run if the sandbox can't start.

```bash
curl -s http://127.0.0.1:8080/health
```

## Use it

### Two texts

```bash
curl -s http://127.0.0.1:8080/api/diff \
  -H 'Content-Type: application/json' \
  -d '{"old_tex": "\\documentclass{article}\n\\begin{document}\nHello world.\n\\end{document}",
       "new_tex": "\\documentclass{article}\n\\begin{document}\nHello there world.\n\\end{document}"}'
```

```json
{"success": true, "diff_tex": "\\documentclass{article}\n%DIF LATEXDIFF DIFFERENCE FILE ...",
 "latexdiff_version": "This is LATEXDIFF 1.3.2 ...", "processing_time_ms": 167, "request_id": "..."}
```

### Two projects (zip)

Needs `ENABLE_MULTIFILE=1`.

```bash
curl -s http://127.0.0.1:8080/api/diff -F old_zip=@old.zip -F new_zip=@new.zip
```

The server finds the main file (the one with `\documentclass` and `\begin{document}`) and returns its choice with the other candidates. To pick one yourself, add `-F main_old=paper.tex -F main_new=paper.tex`. The same projects can be sent as JSON: `{"old_files": {"main.tex": "...", "intro.tex": "..."}, "new_files": {...}}`.

### Options

Add `"options": {...}` to the JSON, or `-F 'options={...}'` with zips.

| Option | Values | Default |
|---|---|---|
| `type` (how changes are marked) | `UNDERLINE`, `CFONT`, `CTRADITIONAL`, `CHANGEBAR`, `BOLD`, `PDFCOMMENT` | `UNDERLINE` |
| `subtype` | `COLOR`, `DVIPSCOL`, `SAFE` | `COLOR` |
| `floattype` | `FLOATSAFE`, `IDENTICAL`, `TRADITIONALSAFE` | `IDENTICAL` |
| `math_markup` | `off`, `coarse`, `fine`, `whole` | `coarse` |

### Errors

Errors come back with `"success": false`, a readable `error`, and an `error_code` where there is a known cause. 400 is a request the server refuses, 413 is too large, 422 is input latexdiff can't compare, 504 is a diff that ran past 30 seconds, and 429 means more than 10 diffs a minute from one address.

## Limits

| What | Limit |
|---|---|
| Each pasted text | 500 KB |
| Each zip | 5 MB on the wire, 4 MB of TeX sources, 100 source files, 500 KB per file |
| Figures, PDFs, `.bib` files | Not read by latexdiff, so not counted |
| Each latexdiff run | 224 MiB memory, 15 s CPU (projects) or 30 s (texts), 3 MB of output |

Two diffs run at once in a 512 MiB container.

## Settings

| Variable | Default | What it does |
|---|---|---|
| `ENABLE_MULTIFILE` | off | `1` accepts projects (zip or JSON files) |
| `ALLOWED_ORIGINS` | none | Comma-separated websites whose pages may call the API from the browser. Unset: no cross-site browser calls |
| `TRUSTED_PROXY_HOPS` | `1` | Proxies in front of the server that add `X-Forwarded-For`; used for the per-address rate limit. `0` when clients connect directly |

The rate limit is kept in memory per instance. On a hosted platform, also cap the number of instances, so heavy use slows the service instead of raising your bill.

## Tests

```bash
docker build -t latexdiff-online .
for t in qa/test_security_limits.py qa/run_security_suite.py qa/test_regressions.py qa/test_multifile.py; do
  docker run --rm --privileged -e ENABLE_MULTIFILE=1 -e PLANTED_TEST_VALUE=planted-value-123 \
    -v "$PWD":/src:ro -w /src --entrypoint python3 latexdiff-online "$t"
done
```

Against a running server: `python3 qa/api_checks.py http://127.0.0.1:8090` and `bash test.sh http://127.0.0.1:8090`. Give each a freshly started server, as together they pass the 10-a-minute limit.

## Licence

Apache 2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)). latexdiff itself is by Frederik Tilmann under GPL-3.0; the image installs it from Debian and runs it as a separate program. Our name and logo are not covered (see [TRADEMARKS.md](TRADEMARKS.md)).
