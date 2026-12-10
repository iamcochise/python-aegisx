import asyncio

import httpx
from httpx._client import UseClientDefault
from httpx._types import AuthTypes

from ._errorhandler import ErrorHandler


class AsyncClient(httpx.AsyncClient):
    error_handler: type[ErrorHandler] = ErrorHandler

    async def send(
        self,
        request: httpx.Request,
        *,
        stream: bool = False,
        auth: AuthTypes | UseClientDefault | None = httpx.USE_CLIENT_DEFAULT,
        follow_redirects: bool | UseClientDefault = httpx.USE_CLIENT_DEFAULT,
    ) -> httpx.Response:
        """Send a request.

        The request is sent as-is, unmodified.

        Typically you'll want to build one with `AsyncClient.build_request()`
        so that any client-level configuration is merged into the request,
        but passing an explicit `httpx.Request()` is supported as well.

        See also: [Request instances][0]

        [0]: /advanced/clients/#request-instances
        """
        if not isinstance(request.stream, httpx.ByteStream):
            raise TypeError('Request body must not be a generator, stream or file-handler')
        with self.error_handler(request) as handler:
            while True:
                response = None
                if response is not None and stream:
                    response.close()
                    response = None
                try:
                    response = await super().send(
                        request,
                        stream=stream,
                        auth=auth,
                        follow_redirects=follow_redirects
                    )
                    response.raise_for_status()
                    break
                except Exception as exc:
                    must_retry, delay = handler.on_exception(exc, response)
                    if not must_retry:
                        # May only happen on HTTPStatusException
                        assert response is not None
                        break
                    if response is not None:
                        response.close()
                    await asyncio.sleep(delay)
                    continue

        assert response is not None
        return response