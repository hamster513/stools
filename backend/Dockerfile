# Build context: repository root (docker build -f backend/Dockerfile .).
# Python 3.13 and the base manifest are shared by both target architectures.
ARG PYTHON_IMAGE=python:3.13-alpine3.23@sha256:bf88c40985006a79ca25458159a4da1dffc457f9ae234e948b2d6df56ca5ebd2
ARG TRIVY_IMAGE=aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb
FROM ${TRIVY_IMAGE} AS trivy

# Read names from the same advisory buckets as Trivy on either target architecture.
FROM --platform=$BUILDPLATFORM ${PYTHON_IMAGE} AS trivy-lookup
ARG TARGETARCH
WORKDIR /build
RUN apk add --no-cache go \
    && go mod init stools.local/trivy-lookup \
    && go get go.etcd.io/bbolt/cmd/bbolt@v1.4.3 \
    && CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /bbolt go.etcd.io/bbolt/cmd/bbolt
# Both target architectures use the same offline vulnerability database.
FROM --platform=$BUILDPLATFORM ${TRIVY_IMAGE} AS trivy-db
RUN trivy image --cache-dir /opt/trivy-cache --download-db-only --disable-telemetry --no-progress \
    && chmod -R a+rX /opt/trivy-cache/db
# Build and sign the SQLite backport against stable Alpine; no edge repositories.
FROM ${PYTHON_IMAGE} AS sqlite-build
RUN apk upgrade --no-cache && apk add --no-cache alpine-sdk readline-dev
COPY backend/docker/sqlite/APKBUILD /build/main/sqlite/APKBUILD
WORKDIR /build/main/sqlite
RUN abuild-keygen -a -n \
    && cp /root/.abuild/*.rsa.pub /etc/apk/keys/ \
    && abuild -F -r \
    && mkdir /out \
    && cp /root/packages/main/*/sqlite-libs-*.apk /out/sqlite-libs.apk \
    && cp /root/.abuild/*.rsa.pub /out/

FROM ${PYTHON_IMAGE} AS build

# Native extension build tools do not enter the runtime image.
RUN apk upgrade --no-cache \
    && apk add --no-cache build-base unixodbc-dev libffi-dev openssl-dev linux-headers 'expat-dev>=2.10.0'
# Replace bundled Expat in both Python XML extensions, using matching verified sources.
RUN wget -q -O /tmp/python.tar.xz "https://www.python.org/ftp/python/${PYTHON_VERSION}/Python-${PYTHON_VERSION}.tar.xz" \
    && echo "${PYTHON_SHA256}  /tmp/python.tar.xz" | sha256sum -c - \
    && mkdir /tmp/python-src \
    && tar -xJf /tmp/python.tar.xz -C /tmp/python-src --strip-components=1
WORKDIR /tmp/python-src
RUN ./configure --with-system-expat --enable-shared --with-ensurepip=no \
    && make -j2 "Modules/pyexpat$(python3-config --extension-suffix)" "Modules/_elementtree$(python3-config --extension-suffix)" \
    && cp Modules/pyexpat*.so Modules/_elementtree*.so /usr/local/lib/python3.13/lib-dynload/ \
    && PYTHONPATH=/tmp/python-src/Lib python -m test test_pyexpat test_xml_etree test_xml_etree_c test_minidom test_sax
WORKDIR /app
COPY backend/pyproject.toml backend/README.md backend/alembic.ini ./
COPY backend/kbaudit ./kbaudit
COPY backend/api ./api
COPY backend/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir -e ".[api]" \
    && /opt/venv/bin/python -m pip uninstall -y pip

FROM ${PYTHON_IMAGE} AS runtime
COPY backend/docker/install-mssql-odbc.sh /tmp/install-mssql-odbc.sh
RUN sh /tmp/install-mssql-odbc.sh && rm /tmp/install-mssql-odbc.sh
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=trivy-lookup /bbolt /usr/local/bin/bbolt
COPY --from=trivy-db /opt/trivy-cache/db/ /opt/trivy-cache/db/
COPY --chmod=444 backend/docker/vendor-oval/catalog.oval /opt/vendor-oval/catalog.oval
COPY --from=sqlite-build /out/*.rsa.pub /etc/apk/keys/
COPY --from=sqlite-build /out/sqlite-libs.apk /tmp/sqlite-libs.apk
# Git is required by the GHSA incremental updater; keep HTTPS trust and native libs.
RUN apk upgrade --no-cache \
    && apk add --no-cache git libffi libstdc++ ca-certificates tzdata 'libexpat>=2.10.0' /tmp/sqlite-libs.apk \
    && python -m pip uninstall -y pip \
    && rm -rf /usr/local/lib/python3.13/ensurepip/_bundled /tmp/sqlite-libs.apk
COPY --from=build /usr/local/lib/python3.13/lib-dynload/pyexpat*.so /usr/local/lib/python3.13/lib-dynload/
COPY --from=build /usr/local/lib/python3.13/lib-dynload/_elementtree*.so /usr/local/lib/python3.13/lib-dynload/
COPY --from=build /opt/venv /opt/venv
# Preserve parser error handling on musl worker threads with a bounded native stack.
COPY backend/docker-sitecustomize.py /opt/venv/lib/python3.13/site-packages/sitecustomize.py
COPY --from=build /app /app
COPY ops/web_stack_fingerprint/ /opt/stools/web_stack_fingerprint/
# Source archives may have restrictive modes; the runtime user must read the app.
RUN chmod -R a+rX /app /opt/stools/web_stack_fingerprint && chmod 0755 /opt/vendor-oval
COPY --from=build /usr/local/bin/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
ENV PATH="/opt/venv/bin:$PATH"
# A clean scanner report alone must not hide outdated embedded libraries.
RUN python -c 'import pyexpat,sqlite3; assert pyexpat.version_info >= (2,10,0); assert sqlite3.sqlite_version_info >= (3,54,1)'
WORKDIR /app

# Preserve the existing data-volume ownership across Debian/Alpine deployments.
RUN mkdir -p /data/archives /document-queue \
    && addgroup -g 10001 stools \
    && adduser -D -H -u 10001 -G stools -s /sbin/nologin stools \
    && chown -R stools:stools /data /document-queue
ENV STOOLS_DATA_DIR=/data

EXPOSE 8000

# alembic внутри entrypoint только говорит с Postgres по сети — писать
# на диск (кроме /data) ему незачем, поэтому переключаемся до него, а не
# после: raw uvicorn под root между ними в принципе не запускается.
USER stools
RUN python -c 'from pathlib import Path; from api.modules.vm.services.vendor_bulletins import load_index; assert load_index(Path("/data"), "redos-7.3").has_bulletins'

# Миграции применяются до старта приложения: иначе сервис поднимается
# с чистыми логами и падает на первом запросе к пустой базе.
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]

# Один воркер намеренно: фоновая обработка снапшота живёт в процессе
# приложения, и второй воркер не увидит её заданий.
#
# --forwarded-allow-ips '*': журнал действий пишет адрес клиента, а к API
# приходит только Caddy — без доверия к его X-Forwarded-For в журнале
# стоял бы адрес прокси, один на всех. Звёздочка безопасна потому, что
# порт API не публикуется наружу (ops/docker-compose.yml): достучаться до
# него и подделать заголовок можно только изнутри сети compose.
#
# --no-access-log: в строке запроса /api/auth/oidc/callback приходит код
# авторизации, и доступ-лог сохранял бы его в логах контейнера открытым
# текстом. Запросы и так видит Caddy впереди, а что сделано — журнал действий.
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--forwarded-allow-ips", "*", "--no-access-log"]
