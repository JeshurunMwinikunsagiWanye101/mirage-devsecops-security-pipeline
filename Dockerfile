FROM python:3.13-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN apt-get update && apt-get upgrade -y \
    && (apt-get purge -y python3-setuptools python3-wheel || true) \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system app && useradd --system --gid app --no-create-home app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && pip install --no-cache-dir --upgrade pip "setuptools>=78.1.1" wheel \
    && rm -rf /usr/local/lib/python3.13/ensurepip \
    && find /usr/lib /usr/local/lib -maxdepth 6 \( -iname "setuptools*.dist-info" -o -iname "setuptools*.egg-info" \) ! -path "/usr/local/lib/python3.13/site-packages/*" -exec rm -rf {} + 2>/dev/null; \
    rm -rf /usr/lib/python3/dist-packages/setuptools /usr/lib/python3/dist-packages/pkg_resources 2>/dev/null; true

COPY sample_app ./sample_app

USER app
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"

CMD ["uvicorn", "sample_app.main:app", "--host", "0.0.0.0", "--port", "8000"]
