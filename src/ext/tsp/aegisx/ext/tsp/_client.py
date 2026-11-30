import concurrent.futures
import hashlib
import logging
import random
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import Future
from typing import Awaitable
from typing import Literal

import httpx
from pyasn1.error import PyAsn1Error

from aegisx.ext.tsp import models
from .types import TimeStampRequest
from .types import TimeStampResponse
from .types import TimeStampToken


AlgorithmTypeAnnotation = Literal['sha256', 'sha384', 'sha512']

TimestampTokenReturn = tuple[models.TimeStampToken, ...] | Awaitable[tuple[models.TimeStampToken, ...]]

logger = logging.getLogger(__name__)


class TimeStampAuthorityClient:
    logger = logger
    common_authorities: list[str] = [
        'http://timestamp.apple.com/ts01',
        'http://timestamp.acs.microsoft.com',
        #'http://timestamp.entrust.net/TSS/RFC3161sha2TS',
        #'http://tsa.startssl.com/rfc3161',
    ]

    certified_authorities: list[str] = [
        # The servers below are exposed by entities that are on the
        # Qualified Trust Service Providers (QTSPs) on the EU Trusted List
        # per 1 december 2026. The list makes a distinction between
        # qualified and unqualified, and active and inactive services.
        # This list must only contain active and qualified services.
        #
        # Belgium - Kingdom of Belgium
        'http://tsa.belgium.be/connect',
        # Spain - Sectigo (Europe) SL
        'http://timestamp.sectigo.com/qualified',

        # Belgium - GlobalSign (this endpoint is not qualified)
        #'http://timestamp.globalsign.com/tsa/r45standard',
        # Bulgaria - BORICA AD (private)
        #'http://tsa.b-trust.org',
        # Bulgaria - Evrotrust Technologies JSC (invalid responses)
        #'http://ts.evrotrust.com/tsa',
        # Bulgaria - InfoNotary PLC
        #'http://ts.infonotary.com/tsa',
        # France - Lex Persona
        #'http://tsa.lex-persona.com/tsa',
        # The Netherlands - DigiCert
        #'http://timestamp.digicert.com', # This is the American sister commpany.
    ]

    @property
    def max_tokens(self):
        return len(self.using)

    def __init__(self, using: list[str] | None = None):
        self.using = using or list(self.certified_authorities)

    def select(self, k: int):
        if k > self.max_tokens:
            raise ValueError(f"Not enough authorities: {len(self.using)}")
        candidates = list(self.using)
        random.shuffle(candidates)
        return candidates

    def timestamp(
        self,
        data: bytes,
        algorithm: AlgorithmTypeAnnotation = 'sha256',
        prehashed: bool = False,
        timeout: int = 10,
        n: int = 2,
        sync: bool = True,
        using: list[str] | None = None
    ) -> TimestampTokenReturn:
        """Make a request to the configured TSA servers to obtain timestamps for the
        given byte-sequence ``data``.
        """
        servers = using or self.select(n)
        if not prehashed:
            h = hashlib.new(algorithm)
            h.update(data)
            digest = h.digest()
        else:
            digest = data
        return self.batch_request(
            n=n,
            using=servers,
            algorithm=algorithm,
            digest=digest,
            timeout=timeout,
            sync=sync
        )

    def batch_request(
        self,
        n: int,
        using: list[str],
        algorithm: AlgorithmTypeAnnotation,
        digest: bytes,
        timeout: int,
        sync: bool = True
    ) -> TimestampTokenReturn:
        if len(using) < n:
            raise ValueError("Not enough servers to obtain different tokens.")
        return self._batch_request_sync(n, using, algorithm, digest, timeout)

    def make_request(self, algorithm: AlgorithmTypeAnnotation, digest: bytes) -> bytes:
        request = TimeStampRequest.new(algorithm, digest)
        return request.encode()

    def _batch_request_sync(
        self,
        n: int,
        using: list[str],
        algorithm: AlgorithmTypeAnnotation,
        digest: bytes,
        timeout: int,
        max_attempts: int = 3,
        _attempts: int = 0
    ) -> tuple[models.TimeStampToken, ...]:
        assert n <= len(using)
        if _attempts >= max_attempts:
            raise RuntimeError(f"Failed to obtain {n} tokens after {_attempts} attempts.")
        using = list(using)
        request = self.make_request(algorithm, digest)
        results: list[models.TimeStampToken] = []
        with httpx.Client(headers={'Content-Type': 'application/timestamp-query'}) as client:
            futures: list[Future[tuple[str, TimeStampToken | None]]] = []
            with ThreadPoolExecutor() as executor:
                for i in range(n):
                    url = using[i]
                    futures.append(executor.submit(self._request_sync, client, url, request, timeout))
                done, _ = concurrent.futures.wait(futures)

        for future in done:
            url, result = future.result()
            using.remove(url)
            if result is None:
                continue
            token = models.TimeStampToken.model_validate_asn(result, url=url)

            # If the digest in the returned token does not match the input,
            # something went wrong.
            if token.dig != digest:
                raise ValueError("The TSA signed the wrong digest.")
            results.append(token)

        n = n - len(results)
        if n > 0:
            _attempts += 1
            if len(using) < n:
                raise RuntimeError(
                    "No more TSAs left to obtain the required amount "
                    "of tokens."
                )
            results.extend(
                self._batch_request_sync(n, using, algorithm, digest, timeout, max_attempts, _attempts)
            )

        return tuple(results)

    def _request_sync(
        self,
        client: httpx.Client,
        url: str,
        content: bytes,
        timeout: int
    ) -> tuple[str, TimeStampToken | None]:
        result = (url, None)
        try:
            response = client.post(
                url=url,
                content=content,
                timeout=timeout,
                follow_redirects=True,
            )
            response.raise_for_status()
            tsr = TimeStampResponse.decode(response.content)
            if not tsr.is_granted():
                result = (url, None)
            result = (url, tsr.time_stamp_token)
        except (httpx.NetworkError, httpx.TimeoutException, httpx.ProxyError): # Network conditions.
            pass
        except (httpx.ProtocolError, httpx.UnsupportedProtocol): # Protocol errors.
            pass
        except httpx.RequestError: # Other errors related to the request.
            pass
        except httpx.HTTPStatusError as e:
            self.logger.critical(
                "Unsuccesful HTTP response (%s) while requesting timestamp from %s",
                e.response.status_code,
                url
            )
        except PyAsn1Error: # Encoding error
            self.logger.critical("Invalid DER-encoding for %s", url)
        except Exception as e:
            self.logger.critical(
                "Caught fatal %s while requesting timestamp from %s",
                repr(e),
                url
            )
        return result