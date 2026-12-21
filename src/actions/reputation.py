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

from ipaddress import ip_address
from urllib.parse import quote

from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput, OutputField
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..otx import Asset, get_object
from ..outputs import DomainReputationOutput, FileReputationOutput, IpReputationOutput, UrlReputationOutput
from . import preserve_failure_parameters


COMMON_SECTIONS = ["general", "geo", "malware", "url_list", "passive_dns"]
DOMAIN_SECTIONS = [*COMMON_SECTIONS, "whois", "http_scans"]
IPV4_SECTIONS = ["general", "reputation", *COMMON_SECTIONS[1:], "http_scans"]
FILE_SECTIONS = ["general", "analysis"]
URL_SECTIONS = ["general", "url_list"]


class DomainReputationParams(Params):
    domain: str = Param(description="Domain to query", primary=True, cef_types=["domain", "url"])
    response_type: str = Param(description="The type of analysis to return", default="general", required=False, value_list=DOMAIN_SECTIONS)


class IPReputationParams(Params):
    ip: str = Param(description="IPv4 or IPv6 to query", primary=True, cef_types=["ip", "ipv6"])
    response_type: str = Param(description="The type of analysis to return", default="general", required=False, value_list=IPV4_SECTIONS)


class FileReputationParams(Params):
    hash: str = Param(description="File hash to query", primary=True, cef_types=["hash", "sha1", "md5", "sha256"])
    response_type: str = Param(description="The type of analysis to return", default="general", required=False, value_list=FILE_SECTIONS)


class URLReputationParams(Params):
    url: str = Param(description="URL to query", primary=True, cef_types=["url"])
    response_type: str = Param(description="The type of analysis to return", default="general", required=False, value_list=URL_SECTIONS)


class ReputationSummary(ActionOutput):
    num_pulses: int = OutputField(example_values=[0, 1, 5, 49])


def _lookup[Output: ActionOutput](
    asset: Asset,
    indicator_type: str,
    indicator: str,
    response_type: str,
    sections: list[str],
    output_type: type[Output],
    soar: SOARClient[ReputationSummary],
    subject: str,
) -> Output:
    response_type = response_type or "general"
    if response_type not in sections:
        raise ActionFailure(f"Please provide a valid value of 'response type' parameter from the given list: {', '.join(sections)}")
    endpoint = f"/api/v1/indicators/{indicator_type}/{quote(indicator, safe='')}/{response_type}"
    payload = get_object(asset, endpoint, domain_lookup=indicator_type == "domain") or {}
    pulse_info = payload.get("pulse_info")
    pulses = pulse_info.get("pulses") if isinstance(pulse_info, dict) else None
    soar.set_summary(ReputationSummary(num_pulses=len(pulses) if isinstance(pulses, list) else 0))
    soar.set_message(f"Successfully retrieved information for {subject}")
    return output_type(**payload)


@preserve_failure_parameters
def domain_reputation(params: DomainReputationParams, asset: Asset, soar: SOARClient[ReputationSummary]) -> DomainReputationOutput:
    domain = params.domain
    if not domain or len(domain) > 255 or domain in {".", ".."} or any(c in domain for c in "@/\\"):
        raise ActionFailure("Malformed domain")
    try:
        address = ip_address(domain)
    except ValueError:
        pass
    else:
        if address.version == 4:
            raise ActionFailure("Malformed domain")
    return _lookup(asset, "domain", domain, params.response_type, DOMAIN_SECTIONS, DomainReputationOutput, soar, "Domain")


@preserve_failure_parameters
def ip_reputation(params: IPReputationParams, asset: Asset, soar: SOARClient[ReputationSummary]) -> IpReputationOutput:
    try:
        version = ip_address(params.ip).version
    except ValueError:
        raise ActionFailure("Malformed IP address") from None
    sections = IPV4_SECTIONS if version == 4 else COMMON_SECTIONS
    return _lookup(asset, f"IPv{version}", params.ip, params.response_type, sections, IpReputationOutput, soar, "IP")


@preserve_failure_parameters
def file_reputation(params: FileReputationParams, asset: Asset, soar: SOARClient[ReputationSummary]) -> FileReputationOutput:
    if not params.hash or params.hash in {".", ".."}:
        raise ActionFailure("Invalid file hash")
    return _lookup(asset, "file", params.hash, params.response_type, FILE_SECTIONS, FileReputationOutput, soar, "File")


@preserve_failure_parameters
def url_reputation(params: URLReputationParams, asset: Asset, soar: SOARClient[ReputationSummary]) -> UrlReputationOutput:
    if not params.url or params.url in {".", ".."}:
        raise ActionFailure("Invalid URL")
    return _lookup(asset, "url", params.url, params.response_type, URL_SECTIONS, UrlReputationOutput, soar, "URL")
