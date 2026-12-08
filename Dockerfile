FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# .dockerignore keeps .env and .tio_keys out of the image.
COPY main.py posture.py tenable_source.py ./
COPY static ./static

RUN useradd --system --uid 10001 --home /app app && mkdir -p /data && chown app /data
USER app

# Keys saved from the settings page go to a volume, not the image.
ENV TIO_KEYS_FILE=/data/.tio_keys
VOLUME ["/data"]

EXPOSE 8000
# Listens on all interfaces inside the container; publish it on 127.0.0.1 only
# (docker run -p 127.0.0.1:8000:8000 ...). The app has no login of its own.
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
