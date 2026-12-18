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

from unittest.mock import Mock

import httpx2
import pytest
from jinja2 import Environment, FileSystemLoader, select_autoescape
from soar_sdk.exceptions import ActionFailure

from src import otx
from src.actions.get_pulses import GetPulsesParams, get_pulses
from src.actions.make_request import OTXRequestParams, make_request
from src.actions.reputation import (
    DomainReputationParams,
    FileReputationParams,
    IPReputationParams,
    URLReputationParams,
    domain_reputation,
    file_reputation,
    ip_reputation,
    url_reputation,
)


@pytest.fixture
def asset():
    return otx.Asset(api_key="test")  # pragma: allowlist secret


@pytest.fixture
def otx_response(monkeypatch):
    response = Mock()
    monkeypatch.setattr(otx, "request", response)
    return response


@pytest.mark.parametrize(
    ("action", "params", "endpoint"),
    [
        (domain_reputation, DomainReputationParams(domain="example.org"), "/api/v1/indicators/domain/example.org/general"),
        (ip_reputation, IPReputationParams(ip="192.0.2.1", response_type=""), "/api/v1/indicators/IPv4/192.0.2.1/general"),
        (ip_reputation, IPReputationParams(ip="2001:db8::1"), "/api/v1/indicators/IPv6/2001%3Adb8%3A%3A1/general"),
        (file_reputation, FileReputationParams(hash="a" * 32), f"/api/v1/indicators/file/{'a' * 32}/general"),
        (
            url_reputation,
            URLReputationParams(url="https://example.org/?q=a&b=c"),
            "/api/v1/indicators/url/https%3A%2F%2Fexample.org%2F%3Fq%3Da%26b%3Dc/general",
        ),
    ],
)
def test_reputation_preserves_vendor_datapaths(action, params, endpoint, asset, otx_response):
    data = {
        "pulse_info": {"pulses": [{"author": {"id": "12"}, "name": "Example", "new_field": True}]},
        "new_root_field": {"nested": 1},
    }
    otx_response.return_value = httpx2.Response(200, json=data)
    soar = Mock()

    result = action(params, asset, soar)

    assert otx_response.call_args.args == (asset, endpoint)
    assert result.model_dump() == data
    assert soar.set_summary.call_args.args[0].num_pulses == 1


def test_ipv6_response_type_rules(asset, otx_response):
    with pytest.raises(ActionFailure, match="valid value"):
        ip_reputation(IPReputationParams(ip="2001:db8::1", response_type="http_scans"), asset, Mock())

    otx_response.assert_not_called()


def test_missing_pulse_is_success_without_data(asset, otx_response):
    soar = Mock()
    otx_response.return_value = httpx2.Response(404, json={"detail": "Not found"})

    assert get_pulses(GetPulsesParams(pulse_id="0" * 24), asset, soar) == []
    soar.set_message.assert_called_once_with("No pulse found")
    soar.set_summary.assert_not_called()


def test_pulse_indicators_and_array_are_preserved(asset, otx_response):
    data = {"malware_families": ["Example"], "indicators": [{"id": 42, "indicator": "example.org", "type": "domain"}]}
    otx_response.return_value = httpx2.Response(200, json=data)
    soar = Mock()

    rows = get_pulses(GetPulsesParams(pulse_id="a" * 24), asset, soar)

    assert [row.model_dump() for row in rows] == [data]
    assert soar.set_summary.call_args.args[0].num_indicators == 1


@pytest.mark.parametrize("path", ["https://example.org/api/v1", "//example.org/api/v1", "/api/../admin", "/api/%2e%2e/login", "/otxapi/"])
def test_make_request_rejects_other_destinations(path, asset, monkeypatch):
    client = Mock()
    monkeypatch.setattr(otx.httpx2, "Client", client)

    with pytest.raises(ActionFailure, match="path under /api/"):
        make_request(OTXRequestParams(http_method="GET", endpoint=path), asset)

    client.assert_not_called()


def test_make_request_auth_and_non_success_response(asset, monkeypatch):
    client = httpx2.Client(transport=httpx2.MockTransport(lambda request: httpx2.Response(409, json={"error": "conflict"}, request=request)))
    request_mock = Mock(wraps=client.request)
    client.request = request_mock
    monkeypatch.setattr(otx.httpx2, "Client", Mock(return_value=client))
    params = OTXRequestParams(
        http_method="POST",
        endpoint="/api/v1/pulses?tag=one",
        headers='{"X-OTX-API-KEY": "override"}',
        query_parameters="tag=two&tag=three",
        body='{"name":"example"}',
    )

    response = make_request(params, asset)

    assert response.status_code == 409
    assert response.response_body == '{"error":"conflict"}'
    assert request_mock.call_args.args == ("POST", "https://otx.alienvault.com/api/v1/pulses")
    assert request_mock.call_args.kwargs["headers"]["X-OTX-API-KEY"] == asset.api_key
    assert request_mock.call_args.kwargs["headers"]["Content-Type"] == "application/json"
    assert request_mock.call_args.kwargs["params"] == [("tag", "one"), ("tag", "two"), ("tag", "three")]


def test_widget_renders_general_response_with_missing_pulse_data():
    env = Environment(loader=FileSystemLoader("templates"), autoescape=select_autoescape())
    template = env.get_template("display_pulses.html")

    result = template.render(results=[{"data": {"indicator": "example.org"}, "param": {"response_type": "general"}}])

    assert "alienvaultotx-app" in result
    assert "No Pulses Found" in result
