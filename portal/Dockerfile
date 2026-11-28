FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
RUN pip install --no-cache-dir flask==3.1.3 gunicorn==27.0.1 hvac==2.4.0 psycopg2-binary==2.9.13
COPY core ./core
COPY portal ./portal
RUN useradd --system --uid 10001 --no-create-home portal
USER portal
EXPOSE 5000
HEALTHCHECK --interval=15s --timeout=3s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=2)"
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "--threads", "4", "--timeout", "30", "--no-control-socket", "portal.app:get_app()"]
