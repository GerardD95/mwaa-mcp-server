# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Fallback Airflow REST API access via CreateWebLoginToken for private webservers.

MWAA's `invoke_rest_api` control-plane action requires the caller to be
network-connected to the environment's VPC through an interface VPC endpoint
for the airflow API. When only the webserver's own VPC endpoint is reachable
(e.g. over a VPN or Direct Connect route), `invoke_rest_api` fails with
`AccessDeniedException` even though the webserver itself is reachable.

In that situation, `CreateWebLoginToken` can be used instead: it mints a
short-lived token that is exchanged for an Airflow session cookie, which is
then used to call the Airflow REST API directly over HTTPS against the
webserver's own endpoint.
"""

import httpx
import time
from awslabs.mwaa_mcp_server.aws_client import get_mwaa_client
from botocore.exceptions import ClientError
from loguru import logger
from typing import Optional


# Airflow session cookies obtained via the web login flow are valid for a
# limited time; refresh proactively before they expire to avoid churn.
_SESSION_TTL_SECONDS = 4 * 60

# In-memory cache of {cache_key: (httpx.Client, expires_at)}.
_session_cache: dict[str, tuple['httpx.Client', float]] = {}


def _cache_key(environment_name: str, region: Optional[str], profile_name: Optional[str]) -> str:
    return f'{environment_name}|{region}|{profile_name}'


def is_private_webserver_access_denied(error: ClientError) -> bool:
    """Check whether a ClientError is the private-webserver InvokeRestApi restriction.

    Args:
        error: The ClientError raised by `invoke_rest_api`.

    Returns:
        True if the error indicates the private-webserver VPC restriction.
    """
    error_info = error.response.get('Error', {})
    if error_info.get('Code') != 'AccessDeniedException':
        return False
    message = error_info.get('Message', '')
    return 'private webserver' in message.lower()


def _get_session_client(
    environment_name: str,
    region: Optional[str],
    profile_name: Optional[str],
) -> httpx.Client:
    """Get a cached or freshly authenticated Airflow webserver HTTP session.

    Args:
        environment_name: Name of the MWAA environment.
        region: AWS region override.
        profile_name: AWS CLI profile name override.

    Returns:
        An httpx.Client authenticated against the environment's webserver,
        with `base_url` set to the webserver's REST API root.
    """
    key = _cache_key(environment_name, region, profile_name)
    cached = _session_cache.get(key)
    if cached is not None:
        client, expires_at = cached
        if time.monotonic() < expires_at:
            return client
        client.close()
        del _session_cache[key]

    mwaa_client = get_mwaa_client(region_name=region, profile_name=profile_name)
    token_response = mwaa_client.create_web_login_token(Name=environment_name)
    web_token = token_response['WebToken']
    hostname = token_response['WebServerHostname']

    base_url = f'https://{hostname}'
    http_client = httpx.Client(base_url=base_url, timeout=30.0)
    try:
        # The login endpoint responds with a redirect and sets the session
        # cookie on the initial response; the redirect target isn't needed,
        # only the cookie, so we don't require a successful final status.
        http_client.post(
            '/aws_mwaa/login',
            data={'token': web_token},
            follow_redirects=True,
        )
    except Exception:
        http_client.close()
        raise

    session_cookie = http_client.cookies.get('session')
    if not session_cookie:
        http_client.close()
        raise RuntimeError(
            'Failed to establish an Airflow session via CreateWebLoginToken: '
            'no session cookie returned.'
        )

    logger.info(f'Authenticated to {environment_name} webserver via CreateWebLoginToken')
    http_client.base_url = f'{base_url}/api/v1'
    _session_cache[key] = (http_client, time.monotonic() + _SESSION_TTL_SECONDS)
    return http_client


def invoke_via_web_login(
    environment_name: str,
    method: str,
    path: str,
    body: Optional[dict] = None,
    query_parameters: Optional[dict] = None,
    region: Optional[str] = None,
    profile_name: Optional[str] = None,
) -> dict:
    """Invoke an Airflow REST API endpoint via a CreateWebLoginToken session.

    Args:
        environment_name: Name of the MWAA environment.
        method: HTTP method (GET, POST, PATCH, PUT, DELETE).
        path: Airflow REST API path (e.g. '/dags'), without the '/api/v1' prefix.
        body: Optional JSON request body.
        query_parameters: Optional query parameters.
        region: AWS region override.
        profile_name: AWS CLI profile name override.

    Returns:
        The parsed JSON response body as a dictionary.

    Raises:
        httpx.HTTPStatusError: If the Airflow REST API returns a non-2xx response.
    """
    client = _get_session_client(environment_name, region, profile_name)

    def _do_request() -> httpx.Response:
        return client.request(
            method,
            path,
            params=query_parameters,
            json=body,
            # Some Airflow REST API endpoints (e.g. task logs) default to
            # text/plain unless JSON is explicitly requested.
            headers={'Accept': 'application/json'},
        )

    response = _do_request()
    if response.status_code == 401:
        # Session may have expired early; force a re-login once and retry.
        key = _cache_key(environment_name, region, profile_name)
        cached = _session_cache.pop(key, None)
        if cached is not None:
            cached[0].close()
        client = _get_session_client(environment_name, region, profile_name)
        response = _do_request()

    response.raise_for_status()
    if not response.content:
        return {}
    return response.json()
