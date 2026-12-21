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

from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import PermissiveActionOutput
from soar_sdk.app import App

from .actions.get_pulses import PulseSummary, get_pulses
from .actions.make_request import make_request
from .actions.reputation import ReputationSummary, domain_reputation, file_reputation, ip_reputation, url_reputation
from .otx import Asset, get_object


app = App(
    name="AlienVault OTX",
    app_type="reputation",
    logo="logo_openthreatexchange.svg",
    logo_dark="logo_openthreatexchange_dark.svg",
    product_vendor="AlienVault",
    product_name="AlienVault OTX",
    publisher="Splunk",
    appid="c939c73f-cb0a-478e-9e47-148d982495db",
    fips_compliant=True,
    asset_cls=Asset,
)


@app.test_connectivity()
def test_connectivity(soar: SOARClient, asset: Asset) -> None:
    """Validate the asset configuration for connectivity using supplied configuration."""
    get_object(asset, "/api/v1/users/me")
    soar.set_message("Test connectivity passed")


@app.view_handler(template="display_pulses.html")
def display_pulses(output: list[PermissiveActionOutput], *, params: list[dict]) -> dict:
    return {
        "results": [
            {"data": row.model_dump(), "param": {"response_type": param.get("response_type") or "general"}}
            for row, param in zip(output, params, strict=True)
        ]
    }


app.action(
    name="domain reputation",
    identifier="domain_reputation",
    description="Queries for domain reputation information",
    action_type="investigate",
    read_only=True,
    view_handler=display_pulses,
    summary_type=ReputationSummary,
)(domain_reputation)
app.action(
    name="ip reputation",
    identifier="ip_reputation",
    description="Queries for IP reputation information",
    verbose="IPv4 supports general, reputation, geo, malware, url_list, passive_dns, and http_scans. "
    "IPv6 supports general, geo, malware, url_list, and passive_dns.",
    action_type="investigate",
    read_only=True,
    view_handler=display_pulses,
    summary_type=ReputationSummary,
)(ip_reputation)
app.action(
    name="file reputation",
    identifier="file_reputation",
    description="Queries for file reputation information",
    action_type="investigate",
    read_only=True,
    view_handler=display_pulses,
    summary_type=ReputationSummary,
)(file_reputation)
app.action(
    name="url reputation",
    identifier="url_reputation",
    description="Queries for URL reputation information",
    action_type="investigate",
    read_only=True,
    view_handler=display_pulses,
    summary_type=ReputationSummary,
)(url_reputation)
app.action(
    name="get pulses",
    identifier="get_pulses",
    description="Get the pulse of the provided pulse ID",
    action_type="investigate",
    read_only=True,
    render_as="table",
    summary_type=PulseSummary,
)(get_pulses)
app.make_request()(make_request)


if __name__ == "__main__":
    app.cli()
