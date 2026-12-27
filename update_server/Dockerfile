FROM python:3.12-slim AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY update_server/__init__.py ./update_server/

FROM base AS api
RUN pip install --no-cache-dir 'fastapi>=0.115,<1' 'uvicorn>=0.30,<1'
COPY update_server/access.py ./update_server/

FROM api AS delivery
COPY update_server/delivery.py ./update_server/
USER 10001
ENTRYPOINT ["python","-m","update_server.delivery"]

FROM api AS admin
RUN pip install --no-cache-dir 'argon2-cffi>=23,<26' 'Jinja2>=3.1.6,<4'
COPY update_server/admin*.py ./update_server/
COPY update_server/admin_templates/ ./update_server/admin_templates/
USER 10001
ENTRYPOINT ["python","-m","update_server.admin"]

FROM base AS collector
COPY collector/pyproject.toml ./collector/
COPY collector/src/ ./collector/src/
RUN pip install --no-cache-dir ./collector
COPY update_server/collect.py ./update_server/
USER 10001
ENTRYPOINT ["python","-m","update_server.collect"]

FROM base AS publisher
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir 'cryptography>=44,<50' 'cvss>=3.6,<4' 'ijson>=3.5,<4'
ENV PYTHONPATH=/app/frontend/public/offline:/app/backend/api/modules/vm/core HOME=/tmp
COPY frontend/public/offline/*.py frontend/public/offline/telegram-sources.json ./frontend/public/offline/
COPY backend/api/modules/vm/core/ghsa.py ./backend/api/modules/vm/core/
COPY update_server/publish*.py update_server/provision.py ./update_server/
USER 10001
ENTRYPOINT ["python","-m","update_server.publisher"]
