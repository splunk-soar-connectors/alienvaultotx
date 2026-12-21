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

import subprocess
import sys
from unittest.mock import MagicMock, Mock

import httpx2
import pytest
from jinja2 import Environment, FileSystemLoader, select_autoescape
from soar_sdk.action_results import ActionResult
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
from src.app import app, display_pulses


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
        "pulse_info": {"references": [], "pulses": [{"author": {"id": "12"}, "name": "Example", "new_field": True}]},
        "new_root_field": {"nested": 1},
    }
    otx_response.return_value = httpx2.Response(200, json=data)
    soar = Mock()

    result = action(params, asset, soar)

    assert otx_response.call_args.args == (asset, endpoint)
    assert result.model_dump() == data
    assert soar.set_summary.call_args.args[0].num_pulses == 1


def test_ipv6_response_type_rules(asset, otx_response):
    result = ip_reputation(IPReputationParams(ip="2001:db8::1", response_type="http_scans"), asset, Mock())

    assert not result.get_status()
    assert "valid value" in result.get_message()
    assert result.get_param()["response_type"] == "http_scans"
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


def test_platform_can_resolve_widget_in_fresh_interpreter():
    subprocess.run(
        [sys.executable, "-c", "import src; assert callable(src.app.display_pulses)"],
        check=True,
    )


def test_view_with_platform_action_result():
    action_result = Mock()
    action_result.get_data.return_value = [{"pulse_info": {"count": 1, "pulses": [{"name": "Smoke pulse", "author": {"username": "tester"}}]}}]
    action_result.get_param.return_value = {"ip": "192.0.2.1", "response_type": "general"}
    context = {"QS": {}, "container": 1, "app": 1, "no_connection": False, "google_maps_key": False}

    result = display_pulses("ip reputation", [({"total_objects": 1, "total_objects_successful": 1}, [action_result])], context)

    assert context["prerender"]
    assert "alienvaultotx-app" in result
    assert "Smoke pulse" in result


@pytest.mark.parametrize(
    ("section", "data", "visible"),
    [
        ("analysis", {"analysis": {"hash": "test hash", "plugins": {}}}, "test hash"),
        ("url_list", {"url_list": [{"url": "https://example.org"}]}, "https://example.org"),
        ("general", {"pulse_info": {"count": 1, "pulses": [{"name": "example pulse"}]}}, "example pulse"),
        ("malware", {"count": 1, "data": [{"date": "2026-12-18", "hash": "test hash"}]}, "test hash"),
    ],
)
def test_widget_renders_records_missing_optional_fields(section, data, visible):
    env = Environment(loader=FileSystemLoader("templates"), autoescape=select_autoescape())
    template = env.get_template("display_pulses.html")
    assert visible in template.render(results=[{"data": data, "param": {"response_type": section}}])


@pytest.mark.parametrize(
    ("action_id", "params", "primary_input"),
    [
        ("domain_reputation", DomainReputationParams(domain="example.org"), "domain"),
        ("ip_reputation", IPReputationParams(ip="192.0.2.1"), "ip"),
        ("file_reputation", FileReputationParams(hash="a" * 32), "hash"),
        ("url_reputation", URLReputationParams(url="https://example.org"), "url"),
        ("get_pulses", GetPulsesParams(pulse_id="a" * 24), "pulse_id"),
    ],
)
def test_registered_lookup_failure_preserves_request_inputs(action_id, params, primary_input, asset, otx_response, monkeypatch):
    otx_response.return_value = httpx2.Response(403, json={"detail": "Access denied"})
    add_result = Mock()
    monkeypatch.setattr(app.actions_manager, "add_result", add_result)

    assert not app.get_actions()[action_id](params, asset=asset, soar=Mock())

    result = add_result.call_args.args[0]
    assert result.get_param()[primary_input] == getattr(params, primary_input)
    assert result.get_data() == []
    assert "Access denied" in result.get_message()


@pytest.mark.parametrize(
    ("pulse_info", "count"),
    [
        ({"pulses": [42, {"name": "complete pulse"}]}, 2),
        ({"pulses": "not an array"}, 0),
        (42, 0),
    ],
)
def test_mixed_pulse_shapes_preserve_raw_data(pulse_info, count, asset, otx_response):
    payload = {"pulse_info": pulse_info}
    otx_response.return_value = httpx2.Response(200, json=payload)
    soar = Mock()

    result = ip_reputation(IPReputationParams(ip="192.0.2.1"), asset, soar)

    assert result.model_dump() == payload
    assert soar.set_summary.call_args.args[0].num_pulses == count


@pytest.mark.parametrize(("variable", "directory"), [("REQUESTS_CA_BUNDLE", False), ("CURL_CA_BUNDLE", True)])
def test_configured_ca_bundle_is_used(asset, monkeypatch, tmp_path, variable, directory):
    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)
    monkeypatch.delenv("CURL_CA_BUNDLE", raising=False)
    path = tmp_path / "bundle"
    if directory:
        path.mkdir()
    else:
        path.touch()
    monkeypatch.setenv(variable, str(path))
    context = Mock()
    client = Mock(return_value=MagicMock())
    monkeypatch.setattr(otx.ssl, "create_default_context", context)
    monkeypatch.setattr(otx.httpx2, "Client", client)

    otx.request(asset, "/api/v1/users/me")
    context.assert_called_once_with(**{"capath" if directory else "cafile": str(path)})
    client.assert_called_once_with(verify=context.return_value, timeout=otx.REQUEST_TIMEOUT)

    otx.request(asset, "/api/v1/users/me", verify=False)
    client.assert_called_with(verify=False, timeout=otx.REQUEST_TIMEOUT)
    assert context.call_count == 1


def test_invalid_ca_bundle_reports_action_failure(asset, monkeypatch):
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/nonexistent/otx-ca-bundle")
    with pytest.raises(ActionFailure, match="Unable to load the configured CA bundle"):
        otx.request(asset, "/api/v1/users/me")


def test_view_for_failed_only_lookup_shows_no_data():
    context = {"QS": {}, "container": 1, "app": 1, "no_connection": False, "google_maps_key": False}
    run = ActionResult(False, "Unavailable", {"ip": "192.0.2.1"})

    result = display_pulses("ip reputation", [({"total_objects": 1, "total_objects_successful": 0}, [run])], context)

    assert "No Data Found" in result


def test_transport_error_does_not_include_the_asset_key(monkeypatch):
    credential = "example credential "
    asset = otx.Asset(api_key=credential)
    client = MagicMock()
    client.__enter__.return_value.request.side_effect = httpx2.LocalProtocolError(f"Illegal header value {credential!r}")
    monkeypatch.setattr(otx.httpx2, "Client", Mock(return_value=client))

    with pytest.raises(ActionFailure, match="Check the asset API key") as failure:
        otx.request(asset, "/api/v1/users/me")

    assert credential not in str(failure.value)


def test_invalid_header_encoding_is_an_action_failure():
    asset = otx.Asset(api_key="\ud800")  # pragma: allowlist secret

    with pytest.raises(ActionFailure, match="Check the asset API key"):
        otx.request(asset, "/api/v1/users/me")
