from typing import Any
from typing import cast

import google.auth
from google.auth.compute_engine import Credentials as ComputeEngineCredentials
from google.auth.exceptions import DefaultCredentialsError
from google.auth.exceptions import RefreshError
from google.auth.impersonated_credentials import Credentials as ImpersonatedCredentials
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials as DefaultCredentials
from google.oauth2.service_account import Credentials as ServiceAccountCredentials


def default() -> (
    ComputeEngineCredentials
    | DefaultCredentials
    | ImpersonatedCredentials
    | ServiceAccountCredentials
):
    """Discover Google Application Default Credentials backed by a service account."""
    try:
        credentials, _ = cast(Any, google.auth.default()) # type: ignore
        if isinstance(credentials, ComputeEngineCredentials):
            credentials.refresh(Request()) # type: ignore
    except (DefaultCredentialsError, RefreshError) as e:
        raise RuntimeError(
            "The aegisx.backends.google.auth.default() function can only discover "
            "credentials from the environment when running on Google Cloud Platform "
            "with an attached service account, when GOOGLE_APPLICATION_CREDENTIALS "
            "is set, or when the local session is authenticated using `gcloud auth "
            "application-default login --impersonate-service-account`."
        ) from e

    if not getattr(credentials, 'service_account_email', None):
        raise RuntimeError(
            "Discovered credentials do not have an associated service account email."
        )
    if not isinstance(
        credentials,
        (
            ComputeEngineCredentials,
            ImpersonatedCredentials,
            DefaultCredentials,
            ServiceAccountCredentials
        )
    ):
        raise RuntimeError(f'Unexpected credentials: {type(credentials).__name__}')

    return credentials