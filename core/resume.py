"""Read a candidate's resume (PDF) to pre-fill the new-case form. Nothing is stored: the file lives in memory and a
temporary folder for a moment, then is gone.

The file comes from outside, so it is treated as hostile:
  * only PDFs: the first bytes must be %PDF- (the file name and the browser's content type are never trusted);
  * at most 5 MB and at most MAX_PAGES pages are read;
  * text is extracted by poppler's pdftotext in a child process with CPU, memory and output limits and a time-out.
    The PDF is never rendered or executed, and the child has no network access in the container;
  * only a few facts are taken from the text (name, email, designation, notice period). The staff member checks them
    before anything is saved."""
from __future__ import annotations

import os
import re
import resource
import subprocess
import tempfile
from typing import Optional

from .cases import looks_like_real_email

MAX_BYTES = 5 * 1024 * 1024
MAX_PAGES = 5
MAX_TEXT = 300_000
TIMEOUT_S = 20


class ResumeError(ValueError):
    """Safe to show to staff."""


def _limits():
    resource.setrlimit(resource.RLIMIT_CPU, (15, 15))
    resource.setrlimit(resource.RLIMIT_AS, (768 * 1024 * 1024, 768 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (32 * 1024 * 1024, 32 * 1024 * 1024))
    os.setsid()


def extract_text(data: bytes) -> str:
    if not data:
        raise ResumeError("Choose a PDF file.")
    if len(data) > MAX_BYTES:
        raise ResumeError("That file is too large (5 MB at most).")
    if not data.startswith(b"%PDF-"):
        raise ResumeError("Only PDF files are accepted.")
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "resume.pdf")
        with open(path, "wb") as fh:
            fh.write(data)
        try:
            r = subprocess.run(["pdftotext", "-l", str(MAX_PAGES), "-enc", "UTF-8", "-nopgbrk", path, "-"],
                               capture_output=True, timeout=TIMEOUT_S, preexec_fn=_limits, cwd=d)
        except subprocess.TimeoutExpired:
            raise ResumeError("That PDF took too long to read. Please type the details instead.") from None
        except OSError:
            raise ResumeError("Reading PDFs is not available on this server.") from None
    if r.returncode != 0:
        raise ResumeError("That PDF could not be read (it may be damaged or password-protected).")
    text = r.stdout.decode("utf-8", "replace")[:MAX_TEXT]
    if len(re.sub(r"\s", "", text)) < 20:
        raise ResumeError("No text could be read from that PDF (it may be a scan). Please type the details instead.")
    return text


_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}")
_NOT_NAME = {"resume", "curriculum", "vitae", "cv", "profile", "summary", "contact", "email", "phone", "address",
             "objective", "education", "experience", "skills", "page", "mobile", "linkedin", "github", "personal",
             "details", "career", "declaration", "references", "projects", "internship", "work", "history"}
_TITLE_WORDS = {"engineer", "intern", "analyst", "manager", "associate", "developer", "designer", "officer", "consultant",
                "coordinator", "scientist", "lead", "director", "executive", "specialist", "researcher", "assistant",
                "fellow", "architect", "administrator", "strategist", "advisor", "head", "trainee", "programmer", "writer"}
_SAFE_TEXT = re.compile(r"^[\w .,&()/'\-]{2,80}$")          # letters, digits and ordinary punctuation only
_NOTICE = re.compile(r"notice\s*period\s*[:\-–]?\s*(\d{1,3})\s*(day|days|week|weeks|month|months)\b", re.I)
_LABELLED_TITLE = re.compile(r"(?im)^(?:designation|position|role|job\s*title|current\s*role|applying\s*for(?:\s*the\s*post\s*of)?)"
                             r"\s*[:\-–]\s*(.{3,80})$")


def _looks_like_name(line: str) -> bool:
    words = line.split()
    if not 2 <= len(words) <= 4 or len(line) > 60:
        return False
    if any(ch.isdigit() or ch in "@:/\\|_#" for ch in line):
        return False
    if {w.lower().strip(".,") for w in words} & _NOT_NAME:
        return False
    return all(all(c.isalpha() or c in ".'-" for c in w) and len(w) <= 30 and w[0].isalpha() for w in words) \
        and (line.isupper() or all(w[0].isupper() for w in words))


def parse(text: str) -> dict:
    """Best-effort facts from resume text. Only keys that were found are returned."""
    out: dict = {}
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    for m in _EMAIL.finditer(text):
        cand = m.group().lower()
        if looks_like_real_email(cand):
            out["candidate_email"] = cand
            break
    name_idx = None
    for i, line in enumerate(lines[:12]):
        if _looks_like_name(line):
            out["candidate_name"] = line.title() if line.isupper() else line
            name_idx = i
            break
    m = _LABELLED_TITLE.search(text)
    if m and _SAFE_TEXT.match(m.group(1).strip().rstrip(".")):
        out["designation"] = m.group(1).strip().rstrip(".")
    else:
        for line in lines[(name_idx + 1 if name_idx is not None else 0):12]:
            words = line.split()
            if (1 <= len(words) <= 7 and {w.lower().strip(",.") for w in words} & _TITLE_WORDS
                    and not any(ch.isdigit() or ch in "@:/" for ch in line) and not line.endswith(".")
                    and _SAFE_TEXT.match(line)):
                out["designation"] = line
                break
    m = _NOTICE.search(text)
    if m:
        n, unit = int(m.group(1)), m.group(2).lower()
        days = n * (30 if unit.startswith("month") else 7 if unit.startswith("week") else 1)
        if 1 <= days <= 180:
            out["notice_period_days"] = days
    return out


def extract_details(data: bytes) -> dict:
    return parse(extract_text(data))
