FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    PORT=8080 \
    KAVACH_GH_APP_HOST=0.0.0.0 \
    KAVACH_GH_API_URL=https://api.github.com

WORKDIR /app

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir "requests>=2.31.0" "cryptography>=41.0.0"

COPY core/ ./core/
COPY cli.py ci_bot.py kavach_license.py pyproject.toml setup.py README.md LICENSE ./

RUN useradd --create-home --uid 10001 kavach \
    && chown -R kavach:kavach /app

USER kavach

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; port = os.getenv('PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=3)"

CMD ["python", "-m", "core.github_app"]
