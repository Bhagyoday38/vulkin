FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    RISK_POLICY_PATH=/app/risk-policy.yaml

WORKDIR /app

COPY pyproject.toml README.md ./
COPY app ./app
COPY cli ./cli
COPY migrations ./migrations
COPY alembic.ini risk-policy.yaml ./

RUN pip install --no-cache-dir .

RUN groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid app --create-home app

USER app

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).read()" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
