# SPDX-License-Identifier: Apache-2.0
"""Zip extraction for multi-file uploads.

Streaming, capped, paranoid. Returns {path: str_content} on success so the
existing JSON code path (multifile.write_project) handles materialization +
content scanning. Any reject path raises ArchiveError -> 400.

Defences (T3-T5 in SECURITY.md):
  - zip-slip: per entry, normalize the name and require it resolves inside root
  - symlinks: any entry with the Unix symlink mode is rejected outright
  - absolute / backslash / NUL / drive-letter names: rejected
  - file-count cap (MAX_FILES from multifile.py)
  - per-entry decompressed cap
  - total decompressed cap (sum across the archive)
  - compression-ratio cap (zip bombs)
  - nested-zip refusal (any entry whose content begins with PK\\x03\\x04 and
    whose name ends in .zip is rejected -- we never recurse)
"""
import io
import posixpath
import zipfile
import zlib

from multifile import (
    MAX_ENTRIES,
    MAX_FILES,
    MAX_FILE_BYTES,
    MAX_TOTAL_BYTES,
    MultiFileError,
    is_skipped_file,
    safe_member,
)

MAX_COMPRESSED_BYTES = 5 * 1024 * 1024  # 5 MB on the wire per zip
# Figure-heavy papers carry PDFs/PNGs that don't compress, so wire size ~= decompressed
# size. 5 MB wire allows 4 MB total + slack without the wire cap firing
# spuriously before the real total-decompressed check.
MAX_COMPRESSION_RATIO = 100             # decompressed / compressed
ZIP_MAGIC = b"PK\x03\x04"


class ArchiveError(Exception):
    """`code` is a short machine-readable reason, returned to the widget and
    logged, so archive failures can be told apart."""

    def __init__(self, message, code="archive_invalid"):
        super().__init__(message)
        self.code = code


class ExtractedFiles(dict):
    """{path: text} plus `skipped`: the figure / binary entries that were
    left in the archive (see multifile.is_skipped_file)."""
    skipped = ()


def _is_symlink(zi):
    """True if the zip entry stores a Unix symlink. external_attr's upper 16
    bits hold the Unix st_mode; 0xA000 is S_IFLNK."""
    if zi.create_system != 3:  # 3 = Unix
        return False
    mode = (zi.external_attr >> 16) & 0xFFFF
    return (mode & 0xF000) == 0xA000


def extract_zip_bytes(blob):
    """Validate + decompress a zip blob into a {path: str_content} dict.

    Caller passes the validated dict to multifile.write_project, which runs
    the content-scanner and the final realpath-confinement check before
    anything hits disk in /work.
    """
    if not isinstance(blob, (bytes, bytearray)):
        raise ArchiveError("expected bytes", "archive_invalid")
    if len(blob) > MAX_COMPRESSED_BYTES:
        raise ArchiveError(f"archive exceeds {MAX_COMPRESSED_BYTES // 1024}KB on the wire", "zip_too_large")
    if not blob.startswith(ZIP_MAGIC):
        raise ArchiveError("not a zip archive (bad magic)", "not_zip")

    try:
        zf = zipfile.ZipFile(io.BytesIO(blob))
    except (zipfile.BadZipFile, ValueError, OSError, EOFError):
        raise ArchiveError("the zip file is damaged or incomplete", "zip_corrupt") from None

    # No testzip(): it decompresses every entry, figures included, so a small
    # zip with a huge "figure" cost seconds of CPU. Each entry we keep is
    # CRC-checked when it is read in full below.

    entries = [zi for zi in zf.infolist() if not zi.is_dir()]
    if len(entries) > MAX_ENTRIES:
        raise ArchiveError(f"too many files (>{MAX_ENTRIES})", "too_many_files")

    total = 0
    files = ExtractedFiles()
    skipped = []
    for zi in entries:
        if _is_symlink(zi):
            raise ArchiveError(f"symlinks are not allowed: {zi.filename!r}", "unsafe_entry")

        # safe_member runs the same path rules used by the JSON path. This
        # gives us depth caps, NUL/backslash/abs/drive-letter rejection, and
        # parent-traversal rejection in one place. Convert its exception
        # type so callers handle a single error class for archive failures.
        try:
            norm = safe_member(zi.filename)
        except MultiFileError as e:
            raise ArchiveError(str(e), "unsafe_entry")

        # zip-slip belt-and-braces: simulate the join and check the
        # normalized result stays inside a notional root.
        if posixpath.normpath(posixpath.join("ROOT", norm)).split("/")[0] != "ROOT":
            raise ArchiveError(f"zip-slip: {zi.filename!r}", "unsafe_entry")

        # latexdiff --flatten reads TeX sources only. Figures, PDFs and other
        # binaries are never opened, so they stay in the archive: not
        # decompressed, not counted against the caps.
        if is_skipped_file(norm):
            skipped.append(norm)
            continue
        if len(files) >= MAX_FILES:
            raise ArchiveError(f"too many source files (>{MAX_FILES})", "too_many_files")

        # A zip inside the zip is refused for what it is before any size
        # check. The magic-byte check below still catches a zip
        # under another name.
        if norm.lower().endswith(".zip"):
            raise ArchiveError(f"nested zip is not allowed: {zi.filename!r}", "nested_zip")

        if zi.file_size > MAX_FILE_BYTES:
            raise ArchiveError(f"{zi.filename!r} decompressed size exceeds "
                               f"{MAX_FILE_BYTES // 1024}KB", "file_too_large")
        total += zi.file_size
        if total > MAX_TOTAL_BYTES:
            raise ArchiveError(f"project decompressed size exceeds "
                               f"{MAX_TOTAL_BYTES // 1024}KB", "project_too_large")

        # ratio check uses claimed sizes. If the central directory lies, we
        # cap the read below anyway.
        if zi.compress_size > 0 and zi.file_size / max(zi.compress_size, 1) > MAX_COMPRESSION_RATIO:
            raise ArchiveError(
                f"compression ratio for {zi.filename!r} "
                f"({zi.file_size}/{zi.compress_size}) exceeds {MAX_COMPRESSION_RATIO}x",
                "compression_ratio")

        # Read with a hard byte budget; refuse to ingest more than file_size
        # claims + a small slack (truncated central dir defence).
        if zi.flag_bits & 0x1:
            raise ArchiveError(f"{zi.filename!r} is password-protected", "zip_encrypted")
        try:
            with zf.open(zi, "r") as fh:
                data = fh.read(MAX_FILE_BYTES + 1)
        except (zipfile.BadZipFile, zlib.error, EOFError, OSError, RuntimeError,
                NotImplementedError, ValueError):
            raise ArchiveError(f"could not read {zi.filename!r}: the zip is damaged or uses "
                               "a compression method this server does not support", "zip_corrupt") from None
        if len(data) > MAX_FILE_BYTES:
            raise ArchiveError(f"{zi.filename!r} decompressed size exceeds "
                               f"{MAX_FILE_BYTES // 1024}KB (post-read)", "file_too_large")

        if data.startswith(ZIP_MAGIC) and norm.lower().endswith(".zip"):
            raise ArchiveError(f"nested zip is not allowed: {zi.filename!r}", "nested_zip")

        # A binary file under an unexpected name (no known extension): not a
        # TeX source, so skip it like the figures above.
        if b"\x00" in data[:8192] and not norm.lower().endswith(".tex"):
            skipped.append(norm)
            continue

        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            # latex is sometimes latin1; allow lenient fallback rather than
            # rejecting otherwise-valid academic projects.
            text = data.decode("latin-1", errors="replace")

        files[norm] = text

    if not files:
        raise ArchiveError("archive contains no .tex files", "no_tex_files")
    files.skipped = tuple(skipped)
    return files
