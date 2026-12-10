import types

import httpx

class ErrorHandler:
    attempts: int
    default_delay: float = 1.0
    max_attempts: int = 5
    max_delay: float = 15

    def __init__(self, request: httpx.Request) -> None:
        self.attempts = 0
        self.request = request

    def can_retry(self):
        return self.attempts < self.max_attempts

    def on_transmission_error(
        self,
        exc: httpx.NetworkError
    ) -> bool:
        return self.request.method in {'HEAD', 'GET', 'OPTIONS'}

    def on_transmission_timeout(
        self,
        exc: httpx.ReadTimeout | httpx.WriteTimeout | httpx.PoolTimeout
    ) -> bool:
        return self.request.method in {'HEAD', 'GET', 'OPTIONS'}

    def on_exception(self, exc: Exception, response: httpx.Response | None) -> tuple[bool, float]:
        # TODO: This fails if the request body uses a generator.
        self.attempts += 1
        must_retry = False
        delay = self.default_delay
        if isinstance(exc, (httpx.ProtocolError, httpx.UnsupportedProtocol, httpx.DecodingError)):
            raise
        elif isinstance(exc, httpx.ProxyError):
            # TODO: For rotating proxies this can safely be retried, but for
            # static proxies there generally is no point.
            if not self.can_retry():
                raise
            must_retry = True
        elif isinstance(exc, httpx.TooManyRedirects):
            raise
        elif isinstance(exc, (httpx.ConnectTimeout, httpx.ConnectError, httpx.PoolTimeout)):
            # Timeout on establishing a connection or other connection errors,
            # such as DNS failures.
            if not self.can_retry():
                raise
            must_retry = True
        elif isinstance(exc,  (httpx.ReadTimeout, httpx.WriteTimeout)):
            if not self.on_transmission_timeout(exc) or not self.can_retry():
                raise
            must_retry = self.can_retry()
        elif isinstance(exc, (httpx.ReadError, httpx.WriteError, httpx.CloseError)):
            # On this condition, the requests could not be completed
            # because of errors during the stream. On this condition
            # by default only safe methods are retried.
            if not self.on_transmission_error(exc) or not self.can_retry():
                raise
            must_retry = True
        elif isinstance(exc, httpx.HTTPStatusError):
            assert response is not None
            match exc.response.status_code:
                case 429:
                    # Rate-limited. TODO: Inspect response header.
                    must_retry = True
                    delay = min(self.attempts * 10, self.max_delay)
                case _:
                    # Do nothing and let the caller handle the response like in
                    # a generic httpx use pattern.
                    must_retry = False
        else:
            must_retry, delay = self.on_uncaught_exception(exc)
        if not self.can_retry():
            must_retry = False
        assert must_retry or response is not None
        return must_retry, delay

    def on_uncaught_exception(self, exc: Exception) -> tuple[bool, float]:
        raise

    def __enter__(self):
        return self

    def __exit__(self, exc_type: type[Exception], exc: Exception, tb: types.TracebackType):
        return