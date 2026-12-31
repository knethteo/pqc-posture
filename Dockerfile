FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy only the runtime files. Never `COPY . .` — secrets (.env, .tio_keys),
# VCS metadata and dev artifacts must not enter the image.
COPY main.py .
COPY pqc_parsers.py .
COPY plugins_registry.py .
COPY pqc_plugins.json .
COPY static/ ./static/

# Run as an unprivileged user. /app remains writable by that user so the app
# can persist .tio_keys when keys are entered in the Settings page.
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin appuser \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request, sys; sys.exit(0 if urllib.request.urlopen('http://localhost:8000/api/status', timeout=3).status == 200 else 1)"

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
