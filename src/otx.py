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
import os
import ssl
from pathlib import Path
from typing import Any

import httpx2
from bs4 import BeautifulSoup
from soar_sdk.asset import AssetField, BaseAsset, FieldCategory
from soar_sdk.exceptions import ActionFailure


BASE_URL = "https://otx.alienvault.com"
REQUEST_TIMEOUT = 120
API_KEY_HEADER = "X-OTX-API-KEY"  # pragma: allowlist secret


class Asset(BaseAsset):
    api_key: str = AssetField(description="AlienVault OTX API Key", category=FieldCategory.CONNECTIVITY, required=True, sensitive=True)


def request(
    asset: Asset,
    endpoint: str,
    *,
    method: str = "GET",
    timeout: int = REQUEST_TIMEOUT,
    verify: bool = True,
    headers: httpx2.Headers | None = None,
    query: list[tuple[str, str]] | None = None,
    content: str | None = None,
) -> httpx2.Response:
    verification: bool | ssl.SSLContext = verify
    if verify and (bundle := os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("CURL_CA_BUNDLE")):
        try:
            if Path(bundle).is_dir():
                verification = ssl.create_default_context(capath=bundle)
            else:
                verification = ssl.create_default_context(cafile=bundle)
        except OSError as exc:
            raise ActionFailure(f"Unable to load the configured CA bundle: {exc}") from exc
    try:
        request_headers = httpx2.Headers(headers)
        request_headers[API_KEY_HEADER] = asset.api_key
        with httpx2.Client(verify=verification, timeout=timeout) as client:
            return client.request(method, BASE_URL + endpoint, headers=request_headers, params=query, content=content)
    except (httpx2.LocalProtocolError, UnicodeError):
        # HTTP libraries can include the raw header value in protocol errors.
        raise ActionFailure("Unable to send the OTX request. Check the asset API key and request headers or body.") from None
    except (httpx2.RequestError, httpx2.InvalidURL) as exc:
        raise ActionFailure(f"Error Connecting to server. Details: {exc}") from exc


def get_object(asset: Asset, endpoint: str, *, domain_lookup: bool = False, missing_pulse_ok: bool = False) -> dict[str, Any] | None:
    response = request(asset, endpoint)
    content_type = response.headers.get("Content-Type", "").lower()
    status = response.status_code
    if "html" in content_type:
        if domain_lookup:
            raise ActionFailure("Parameter 'domain' failed validation")
        soup = BeautifulSoup(response.text, "html.parser")
        for element in soup(["script", "style", "footer", "nav"]):
            element.decompose()
        raise ActionFailure(f"Status Code: {status}. Data from server:\n{soup.get_text(strip=True, separator=chr(10))}")
    if not response.content and status == 200:
        return {}
    if not response.content:
        raise ActionFailure(f"Status code: {status}, Empty response and no information in the header")
    if "json" not in content_type:
        raise ActionFailure(f"Can't process response from server. Status Code: {status} Data from server: {response.text}")
    try:
        # SOAR cannot store embedded NUL characters. Preserve the legacy escaped value.
        data = json.loads(json.dumps(response.json()).replace(r"\u0000", r"\\u0000"))
    except ValueError as exc:
        raise ActionFailure(f"Unable to parse JSON response. Error: {exc}") from exc
    if status == 404 and missing_pulse_ok:
        return None
    if not response.is_success:
        raise ActionFailure(f"Error from server. Status Code: {status} Data from server: {response.text}")
    if not isinstance(data, dict):
        raise ActionFailure("OTX returned JSON in an unexpected format. Expected an object.")
    return data
