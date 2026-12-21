"""Omit input values from validation errors on forms containing credentials."""
from collections.abc import Callable, Coroutine
from typing import Any

from fastapi import HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute


class SecretFormRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        original = super().get_route_handler()

        async def handler(request: Request) -> Response:
            try:
                return await original(request)
            except RequestValidationError as exc:
                # Pydantic model-level errors otherwise echo the complete form,
                # including the plaintext password. Keep only safe diagnostics.
                errors = [{key: error[key] for key in ('loc', 'msg', 'type')} for error in exc.errors()]
                for error in errors:
                    if error["type"] == "extra_forbidden":
                        # The unknown field name itself is untrusted form input.
                        error["loc"] = error["loc"][:-1]
                raise HTTPException(422, errors) from None
        return handler
