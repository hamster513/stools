"""Build explicit HTTP(S) proxy transports for requests originating in STools."""
import ssl
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import httpx
from pydantic import SecretStr


def client_options(proxy: SecretStr | None, *, trust_env: bool = True) -> dict[str, Any]:
    if not proxy:
        return {} if trust_env else {"trust_env": False}
    # Reuse the deployment's CA bundle for the destination and, with HTTPS, the proxy.
    # Explicit routing must not be bypassed by NO_PROXY or an ambient proxy setting.
    context = ssl.create_default_context()
    address = proxy.get_secret_value()
    return {"proxy": httpx.Proxy(address, ssl_context=context if address.startswith("https:") else None),
            "verify": context, "trust_env": False}


@contextmanager
def download_stream(client: httpx.Client, url: str, **options: Any) -> Iterator[httpx.Response]:
    try:
        with client.stream("GET", url, **options) as response:
            yield response
    except httpx.ProxyError as exc:
        # A proxy controls its own reason phrase. Job history is visible to analysts.
        raise ValueError(proxy_error_message(exc)) from None


def proxy_error_message(exc: Exception) -> str:
    if "407" in str(exc):
        return "Прокси отклонил авторизацию (HTTP 407)"
    return "Прокси не разрешил соединение с внешним сервисом"
