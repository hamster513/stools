# ruff: noqa: SIM117
"""Real TLS and CONNECT transport: no mock transport or direct-route fallback."""
import base64
import json
import select
import socket
import socketserver
import ssl
import subprocess
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from api.modules.vm.services.trends.client import CollectorClient, CollectorError
from api.modules.vm.services.trends.settings import TrendConnectionIn


@pytest.fixture
def certificates(tmp_path):
    config = tmp_path / 'openssl.cnf'
    config.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost\nbasicConstraints=critical,CA:TRUE\n')
    cert, key = tmp_path/'cert.pem', tmp_path/'key.pem'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-config', str(config), '-keyout', str(key), '-out', str(cert)], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return context, cert.read_text()


@contextmanager
def serving(server, context=None):
    if context:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@contextmanager
def loopback_proxy(context, scheme, expected_auth):
    requests, tunnels = [], []
    class Origin(BaseHTTPRequestHandler):
        def do_HEAD(self):
            requests.append((self.path, self.headers.get('Authorization'), self.headers.get('Proxy-Authorization')))
            self.send_response(401)
            self.send_header('WWW-Authenticate', 'Bearer')
            self.end_headers()

        def do_GET(self):
            requests.append((self.path, self.headers.get('Authorization'), self.headers.get('Proxy-Authorization')))
            payload = json.dumps({'protocol_version': 1, 'collector_id': 'test', 'epoch': 'one', 'last_seq': 2}).encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        def log_message(self, *args):
            pass
    class Proxy(socketserver.StreamRequestHandler):
        def handle(self):
            first = self.rfile.readline().decode().strip()
            headers = {}
            while line := self.rfile.readline().decode().strip():
                key, value = line.split(':', 1)
                headers[key.lower()] = value.strip()
            tunnels.append((first, headers))
            if headers.get('proxy-authorization') != expected_auth:
                self.wfile.write(b'HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n')
                self.wfile.flush()
                return
            target = first.split()[1]
            if target != f'localhost:{origin}':
                self.wfile.write(b'HTTP/1.1 403 Forbidden\r\n\r\n')
                return
            with socket.create_connection(('127.0.0.1', origin), timeout=5) as upstream:
                self.wfile.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
                self.wfile.flush()
                while True:
                    ready, _, _ = select.select([self.connection, upstream], [], [], 3)
                    if not ready:
                        return
                    for src in ready:
                        data = src.recv(65536)
                        if not data:
                            return
                        (upstream if src is self.connection else self.connection).sendall(data)
    with serving(ThreadingHTTPServer(('127.0.0.1', 0), Origin), context) as origin:
        with serving(socketserver.ThreadingTCPServer(('127.0.0.1', 0), Proxy), context if scheme == 'https' else None) as port:
            yield origin, port, requests, tunnels


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_direct_http_connect_https_proxy_and_failure_no_fallback(certificates, scheme):
    context, pem = certificates
    auth = "Basic " + base64.b64encode(b"proxy:secret").decode()
    with loopback_proxy(context, scheme, auth) as (origin, port, requests, tunnels):
        base = {"url": f"https://localhost:{origin}", "token": "private-token", "ca_pem": pem}
        with CollectorClient(TrendConnectionIn(**base)) as client:
            expected = client.info()
        config = {**base, "proxy_enabled": True, "proxy_scheme": scheme, "proxy_host": "localhost",
                  "proxy_port": port, "proxy_username": "proxy", "proxy_password": "secret", "proxy_ca_pem": pem}
        with CollectorClient(TrendConnectionIn(**config)) as client:
            assert client.info() == expected
        with CollectorClient(TrendConnectionIn(**{**config, "proxy_password": "wrong"})) as client:
            with pytest.raises(CollectorError, match="прокси"):
                client.info()
        assert len(requests) == 2
        assert all(token == "Bearer private-token" and proxy_auth is None for _, token, proxy_auth in requests)
        assert all("authorization" not in headers for _, headers in tunnels)
        with CollectorClient(TrendConnectionIn(**{**base, "ca_pem": ""})) as client:
            with pytest.raises(CollectorError, match="TLS"):
                client.info()


@pytest.mark.parametrize("scheme", ["http", "https"])
@pytest.mark.parametrize("basic", [False, True])
def test_platform_proxy_tunnel(certificates, tmp_path, monkeypatch, scheme, basic):
    from urllib.request import Request

    from pydantic import SecretStr

    from api.outbound_proxy import StoredProxy
    from kbaudit.attack.provider import ModelError, remote_json

    context, pem = certificates
    ca = tmp_path / "trust.pem"
    ca.write_text(pem)
    monkeypatch.setenv("SSL_CERT_FILE", str(ca))
    monkeypatch.setenv("NO_PROXY", "*")
    password = "p@ss:%/+#"
    auth = "Basic " + base64.b64encode(("a@b:" + password).encode()).decode() if basic else None
    with loopback_proxy(context, scheme, auth) as (origin, port, requests, tunnels):
        config = StoredProxy(enabled=True, address=f"{scheme}://localhost:{port}",
                             auth="basic" if basic else "none", username="a@b", password=SecretStr(password))
        request = Request(f"https://localhost:{origin}/models", headers={"Authorization": "Bearer model-token"})
        assert remote_json(request, 5, config.url_for("llm"))["collector_id"] == "test"
        assert requests == [("/models", "Bearer model-token", None)]
        assert len(tunnels) == 1 and tunnels[0][1].get("proxy-authorization") == auth
        assert "authorization" not in tunnels[0][1]
        wrong = config.model_copy(update={"auth": "basic", "password": SecretStr("incorrect")})
        with pytest.raises(ModelError, match="407") as exc:
            remote_json(request, 5, wrong.url_for("llm"))
        assert "incorrect" not in str(exc.value) and len(requests) == 1 and len(tunnels) == 2


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_update_proxy_preview_connects_without_sending_key(auth_client, certificates, scheme, tmp_path, monkeypatch):
    from api.modules.vm.services import remote_settings

    context, pem = certificates
    ca = tmp_path / "proxy.pem"
    ca.write_text(pem)
    monkeypatch.setenv("SSL_CERT_FILE", str(ca))
    monkeypatch.setenv("NO_PROXY", "*")
    expected = "Basic " + base64.b64encode(b"a@b:temp:@#/%").decode()
    with loopback_proxy(context, scheme, expected) as (origin, port, requests, tunnels):
        settings = remote_settings.RemoteSettings(
            mode="server", url=f"https://localhost:{origin}", ca_pem=pem, token="enc:unused"
        )
        monkeypatch.setattr(remote_settings, "load_remote_settings", lambda db: settings)
        form = {"enabled": True, "address": f"{scheme}://localhost:{port}", "auth": "basic",
                "username": "a@b", "password": "temp:@#/%"}
        route = "/api/settings/proxy"
        result = auth_client.post(route + "/test", json=form)
        assert result.is_success and result.json()["target"] == "server"
        assert requests == [("/v1/catalog", None, None)]
        assert len(tunnels) == 1 and tunnels[0][1]["proxy-authorization"] == expected
        assert "authorization" not in tunnels[0][1]
        failed = auth_client.post(route + "/test", json={**form, "password": "incorrect"})
        assert failed.status_code == 502 and "407" in failed.text and "incorrect" not in failed.text
        assert len(tunnels) == 2 and len(requests) == 1
        assert auth_client.get(route).json()["enabled"] is False
