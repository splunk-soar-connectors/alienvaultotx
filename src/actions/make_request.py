#
# Copyright (c) 2019-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.

import json
from urllib.parse import unquote, urlsplit

import httpx2
from soar_sdk.action_results import MakeRequestOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import MakeRequestParams, Param

from ..otx import REQUEST_TIMEOUT, Asset, request


HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]


class OTXRequestParams(MakeRequestParams):
    endpoint: str = Param(description="Path on the AlienVault OTX API, for example /api/v1/pulses/subscribed.", required=True)
    timeout: int = Param(description="Positive request timeout in seconds. The default is 120.", required=False)


def _build_query(base_query: str, query: str | None) -> list[tuple[str, str]]:
    pairs = httpx2.QueryParams(base_query).multi_items()
    if query:
        try:
            values = json.loads(query)
        except json.JSONDecodeError:
            values = query.removeprefix("?")
        else:
            if not isinstance(values, dict):
                raise ActionFailure("Query parameters must be a JSON object or a query string.")
        pairs.extend(httpx2.QueryParams(values).multi_items())
    return pairs


def make_request(params: OTXRequestParams, asset: Asset) -> MakeRequestOutput:
    """Send an authenticated request to an AlienVault OTX API endpoint. Inspect status_code for the HTTP outcome."""
    method = params.http_method.upper()
    if method not in HTTP_METHODS:
        raise ActionFailure(f"HTTP method must be one of {', '.join(HTTP_METHODS)}.")
    timeout = REQUEST_TIMEOUT if params.timeout is None else params.timeout
    if timeout <= 0:
        raise ActionFailure("Timeout must be a positive number of seconds.")

    try:
        endpoint = urlsplit(params.endpoint.strip())
    except ValueError:
        raise ActionFailure("Invalid endpoint path.") from None
    decoded_path = unquote(endpoint.path)
    if (
        endpoint.scheme
        or endpoint.netloc
        or endpoint.fragment
        or not endpoint.path.startswith("/api/")
        or "\\" in decoded_path
        or any(segment in {".", ".."} for segment in decoded_path.split("/"))
    ):
        raise ActionFailure("Endpoint must be a path under /api/ on the AlienVault OTX host.")

    try:
        values = json.loads(params.headers) if params.headers else {}
    except ValueError:
        raise ActionFailure("Headers must be a JSON object with string values.") from None
    if not isinstance(values, dict) or any(not isinstance(value, str) for value in values.values()):
        raise ActionFailure("Headers must be a JSON object with string values.")
    if any(key.lower() in {"host", "content-length", "transfer-encoding"} for key in values):
        raise ActionFailure("Host and HTTP framing headers are managed by the connector.")
    try:
        headers = httpx2.Headers(values)
    except (UnicodeError, ValueError):
        raise ActionFailure("Invalid request headers.") from None
    if params.body is not None:
        try:
            json.loads(params.body)
        except ValueError:
            pass
        else:
            headers.setdefault("Content-Type", "application/json")

    response = request(
        asset,
        endpoint.path,
        method=method,
        timeout=timeout,
        verify=params.verify_ssl,
        headers=headers,
        query=_build_query(endpoint.query, params.query_parameters),
        content=params.body,
    )
    return MakeRequestOutput(status_code=response.status_code, response_body=response.text)
