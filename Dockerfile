FROM python:3.15-slim

# Force UTF-8 so latexdiff output decoding never depends on the container
# locale (prevents UnicodeDecodeError on non-ASCII academic text).
ENV PYTHONUTF8=1 \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PYTHONUNBUFFERED=1

# latexdiff is pinned: 1.4.x loads a different preamble for
# --subtype=COLOR, our default, and every default diff stops compiling. If
# Debian drops 1.3.2-1 the build fails here on purpose: test a new version
# with the qa/ tests before changing the pin.
# upgrade: the base image can lag behind Debian's security fixes.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends \
        latexdiff=1.3.2-1 \
        perl \
        libalgorithm-diff-perl \
        bubblewrap \
        tini \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip==26.3.1 \
    && pip install --no-cache-dir -r requirements.txt

COPY app.py multifile.py archive.py sandbox.py ./

EXPOSE 8080

# tini runs as process 1 and collects the sandbox's finished helper
# processes. Without it gunicorn (process 1) collected them and logged each
# as a false "[ERROR] Worker (pid:N) exited with code 2" after each diff.
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "1", "--threads", "2", "--timeout", "60", "app:app"]
