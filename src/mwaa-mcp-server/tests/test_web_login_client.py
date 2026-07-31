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
# ruff: noqa: D101, D102, D103
"""Tests for the CreateWebLoginToken fallback client."""

import httpx
import pytest
from awslabs.mwaa_mcp_server import web_login_client
from awslabs.mwaa_mcp_server.web_login_client import (
    invoke_via_web_login,
    is_private_webserver_access_denied,
)
from botocore.exceptions import ClientError
from unittest.mock import MagicMock, patch


@pytest.fixture(autouse=True)
def clear_session_cache():
    """Ensure the module-level session cache is empty before/after each test."""
    web_login_client._session_cache.clear()
    yield
    for client, _ in web_login_client._session_cache.values():
        client.close()
    web_login_client._session_cache.clear()


class TestIsPrivateWebserverAccessDenied:
    def test_matches_private_webserver_message(self):
        error = ClientError(
            {
                'Error': {
                    'Code': 'AccessDeniedException',
                    'Message': 'Private webserver environments can only call '
                    'InvokeRestApi within a VPC.',
                },
            },
            'InvokeRestApi',
        )
        assert is_private_webserver_access_denied(error) is True

    def test_ignores_other_access_denied_messages(self):
        error = ClientError(
            {'Error': {'Code': 'AccessDeniedException', 'Message': 'Not authorized'}},
            'InvokeRestApi',
        )
        assert is_private_webserver_access_denied(error) is False

    def test_ignores_other_error_codes(self):
        error = ClientError(
            {'Error': {'Code': 'ValidationException', 'Message': 'Private webserver'}},
            'InvokeRestApi',
        )
        assert is_private_webserver_access_denied(error) is False


class TestInvokeViaWebLogin:
    @patch('awslabs.mwaa_mcp_server.web_login_client.get_mwaa_client')
    def test_success_authenticates_and_calls_api(self, mock_get_client):
        mock_client = MagicMock()
        mock_client.create_web_login_token.return_value = {
            'WebToken': 'test-token',
            'WebServerHostname': 'example-vpce.airflow.amazonaws.com',
        }
        mock_get_client.return_value = mock_client

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == '/aws_mwaa/login':
                return httpx.Response(
                    302,
                    headers={'set-cookie': 'session=abc123; Path=/; HttpOnly'},
                )
            if request.url.path == '/api/v1/dags':
                return httpx.Response(200, json={'dags': [], 'total_entries': 0})
            raise AssertionError(f'Unexpected request to {request.url}')

        transport = httpx.MockTransport(handler)

        original_client_cls = httpx.Client
        with patch.object(
            httpx, 'Client', lambda **kwargs: original_client_cls(transport=transport, **kwargs)
        ):
            result = invoke_via_web_login(
                environment_name='test-env',
                method='GET',
                path='/dags',
            )

        assert result == {'dags': [], 'total_entries': 0}
        mock_client.create_web_login_token.assert_called_once_with(Name='test-env')

    @patch('awslabs.mwaa_mcp_server.web_login_client.get_mwaa_client')
    def test_no_session_cookie_raises(self, mock_get_client):
        mock_client = MagicMock()
        mock_client.create_web_login_token.return_value = {
            'WebToken': 'test-token',
            'WebServerHostname': 'example-vpce.airflow.amazonaws.com',
        }
        mock_get_client.return_value = mock_client

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(302)

        transport = httpx.MockTransport(handler)

        original_client_cls = httpx.Client
        with patch.object(
            httpx, 'Client', lambda **kwargs: original_client_cls(transport=transport, **kwargs)
        ):
            with pytest.raises(RuntimeError, match='no session cookie returned'):
                invoke_via_web_login(
                    environment_name='test-env',
                    method='GET',
                    path='/dags',
                )

    @patch('awslabs.mwaa_mcp_server.web_login_client.get_mwaa_client')
    def test_http_error_propagates(self, mock_get_client):
        mock_client = MagicMock()
        mock_client.create_web_login_token.return_value = {
            'WebToken': 'test-token',
            'WebServerHostname': 'example-vpce.airflow.amazonaws.com',
        }
        mock_get_client.return_value = mock_client

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == '/aws_mwaa/login':
                return httpx.Response(
                    302,
                    headers={'set-cookie': 'session=abc123; Path=/; HttpOnly'},
                )
            return httpx.Response(404, json={'title': 'Not Found'})

        transport = httpx.MockTransport(handler)

        original_client_cls = httpx.Client
        with patch.object(
            httpx, 'Client', lambda **kwargs: original_client_cls(transport=transport, **kwargs)
        ):
            with pytest.raises(httpx.HTTPStatusError):
                invoke_via_web_login(
                    environment_name='test-env',
                    method='GET',
                    path='/dags/missing',
                )
