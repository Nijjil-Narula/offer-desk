# The "desk" image: staff-side code (Phase 5 CLI now; the TA / approver dashboard in Phase 6).
# WeasyPrint needs Pango; pdftotext (poppler) is used by the draft validator; DejaVu gives Latin + the rupee sign,
# Lohit gives Devanagari for candidate addresses written in Hindi.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 XDG_CACHE_HOME=/tmp/.cache
RUN apt-get update && apt-get install -y --no-install-recommends \
      libpango-1.0-0 libpangoft2-1.0-0 poppler-utils fonts-dejavu-core fonts-lohit-deva \
    && fc-cache -f \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn==27.0.1
COPY core ./core
COPY scripts ./scripts
COPY templates ./templates
COPY desk ./desk
COPY phase5_check.py phase6_check.py ./
RUN useradd --system --uid 10002 --no-create-home desk
USER desk
CMD ["python", "-m", "scripts.make_draft", "--help"]
