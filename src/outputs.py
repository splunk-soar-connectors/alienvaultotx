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

from soar_sdk.action_results import OutputField, PermissiveActionOutput

from .analysis import FileAnalysis
from .common import (
    BaseIndicator,
    FalsePositive,
    FileReputationBaseIndicator,
    FileReputationPulseInfo,
    GetPulsesGroups,
    GetPulsesPulseAuthor,
    IndicatorDetail,
    Indicators,
    IpReputationBaseIndicator,
    IpReputationIndicatorDetail,
    IpReputationPassiveDns,
    IpReputationPulseInfo,
    IpReputationURLRecord,
    PassiveDns,
    PulseInfo,
    Related,
    URLRecord,
    UrlReputationBaseIndicator,
    UrlReputationPulseInfo,
    UrlReputationURLRecord,
    Validation,
)


class DomainReputationOutput(PermissiveActionOutput):
    accuracy_radius: int | None = OutputField(example_values=[50])
    actual_size: int | None = OutputField(example_values=[59581])
    alexa: str | None = OutputField(example_values=["http://www.test.com/siteinfo/test.abc.com"], cef_types=["url"])
    area_code: int | None = OutputField(example_values=[0])
    asn: str | None = OutputField(example_values=["AS25875 friendfinder networks inc"])
    base_indicator: BaseIndicator | None = None
    charset: int | None = OutputField(example_values=[0])
    city: str | None = OutputField(example_values=["Gilroy"])
    city_data: bool | None = None
    continent_code: str | None = OutputField(example_values=["NA"])
    count: int | None = OutputField(example_values=[3])
    country_code: str | None = OutputField(example_values=["US"])
    country_code2: str | None = OutputField(example_values=["US"])
    country_code3: str | None = OutputField(example_values=["USA"])
    country_name: str | None = OutputField(example_values=["United States of America"])
    data: list[IndicatorDetail] | None = None
    dma_code: int | None = OutputField(example_values=[807])
    false_positive: list[FalsePositive] | None = None
    flag_title: str | None = OutputField(example_values=["United States of America"])
    flag_url: str | None = OutputField(example_values=["/assets/images/flags/us.png"])
    full_size: int | None = OutputField(example_values=[59581])
    has_next: bool | None = None
    indicator: str | None = OutputField(example_values=["test.abc.com"])
    latitude: float | None = OutputField(example_values=[37.0156])
    limit: int | None = OutputField(example_values=[10])
    longitude: float | None = OutputField(example_values=[-121.5779])
    page_num: int | None = OutputField(example_values=[1])
    paged: bool | None = None
    passive_dns: list[PassiveDns] | None = None
    postal_code: str | None = OutputField(example_values=["95020"])
    pulse_info: PulseInfo | None = None
    region: str | None = OutputField(example_values=["CA"])
    related: list[Related] | None = None
    sections: list[str] | None = OutputField(example_values=["http_scans"], cef_types=["url"])
    size: int | None = OutputField(example_values=[625])
    subdivision: str | None = OutputField(example_values=["CA"])
    type: str | None = OutputField(example_values=["domain"])
    type_title: str | None = OutputField(example_values=["Domain"])
    url_list: list[URLRecord] | None = None
    validation: list[Validation] | None = None
    whois: str | None = OutputField(example_values=["http://whois.domaintools.com/test.abc.com"], cef_types=["url"])


class IpReputationOutput(PermissiveActionOutput):
    error: str | None = OutputField(
        example_values=[
            "No http scans record, only got : {'status': 'ok', 'cached': True, 'data': {'host': '2a03:2880:10:1f02:face:b00c:0:25', 'scanRecord': None}}"
        ],
        alias="Error",
    )
    accuracy_radius: int | None = OutputField(example_values=[1000])
    actual_size: int | None = OutputField(example_values=[0])
    area_code: int | None = OutputField(example_values=[0])
    asn: str | None = OutputField(example_values=["AS94271 TestAbc, Inc."])
    base_indicator: IpReputationBaseIndicator | None = None
    charset: int | None = OutputField(example_values=[0])
    city: str | None = OutputField(example_values=["Bengaluru"])
    city_data: bool | None = None
    continent_code: str | None = OutputField(example_values=["AS"])
    count: int | None = OutputField(example_values=[0])
    country_code: str | None = OutputField(example_values=["IN"])
    country_code2: str | None = OutputField(example_values=["IN"])
    country_code3: str | None = OutputField(example_values=["IND"])
    country_name: str | None = OutputField(example_values=["India"])
    data: list[IpReputationIndicatorDetail] | None = None
    dma_code: int | None = OutputField(example_values=[0])
    flag_title: str | None = OutputField(example_values=["India"])
    flag_url: str | None = OutputField(example_values=["/static/img/flags/in.png"])
    full_size: int | None = OutputField(example_values=[0])
    has_next: bool | None = None
    indicator: str | None = OutputField(example_values=["8.8.8.8"], cef_types=["ip"])
    latitude: float | None = OutputField(example_values=[12.9833])
    limit: int | None = OutputField(example_values=[10])
    longitude: float | None = OutputField(example_values=[77.5833])
    page_num: int | None = OutputField(example_values=[1])
    paged: bool | None = None
    passive_dns: list[IpReputationPassiveDns] | None = None
    postal_code: str | None = OutputField(example_values=["560100"])
    pulse_info: IpReputationPulseInfo | None = None
    region: str | None = OutputField(example_values=["KA"])
    reputation: int | None = None
    sections: list[str] | None = OutputField(example_values=["http_scans"], cef_types=["url"])
    size: int | None = OutputField(example_values=[0])
    subdivision: str | None = OutputField(example_values=["MH"])
    type: str | None = OutputField(example_values=["IPv4"])
    type_title: str | None = OutputField(example_values=["IPv4"])
    url_list: list[IpReputationURLRecord] | None = None
    whois: str | None = OutputField(example_values=["http://whois.domaintools.com/8.8.8.8"], cef_types=["url"])


class FileReputationOutput(PermissiveActionOutput):
    analysis: FileAnalysis | None = None
    base_indicator: FileReputationBaseIndicator | None = None
    indicator: str | None = OutputField(example_values=["c6966d9557a9d5ffbbcd7866d45eddff30a9fd99"], cef_types=["hash", "sha1", "md5", "sha256"])
    page_type: str | None = OutputField(example_values=["PEXE"])
    pulse_info: FileReputationPulseInfo | None = None
    sections: list[str] | None = OutputField(example_values=["analysis"])
    type: str | None = OutputField(example_values=["sha1"])
    type_title: str | None = OutputField(example_values=["FileHash-SHA1"])


class UrlReputationOutput(PermissiveActionOutput):
    accuracy_radius: int | None = OutputField(example_values=[500])
    alexa: str | None = None
    area_code: int | None = OutputField(example_values=[0])
    base_indicator: UrlReputationBaseIndicator | None = None
    charset: int | None = OutputField(example_values=[0])
    city: str | None = OutputField(example_values=["Arezzo"])
    city_data: bool | None = None
    continent_code: str | None = OutputField(example_values=["EU"])
    country_code: str | None = OutputField(example_values=["IT"])
    country_code2: str | None = OutputField(example_values=["IT"])
    country_code3: str | None = OutputField(example_values=["ITA"])
    country_name: str | None = OutputField(example_values=["Italy"])
    dma_code: int | None = OutputField(example_values=[0])
    domain: str | None = OutputField(cef_types=["domain"])
    flag_title: str | None = OutputField(example_values=["Italy"])
    flag_url: str | None = OutputField(example_values=["/assets/images/flags/it.png"])
    hostname: str | None = OutputField(cef_types=["host name"])
    indicator: str | None = OutputField(example_values=["http://190.191.218.44:80"], cef_types=["url"])
    latitude: float | None = OutputField(example_values=[43.4631])
    longitude: float | None = OutputField(example_values=[11.8783])
    net_loc: str | None = OutputField(example_values=["www.test.com"])
    postal_code: str | None = OutputField(example_values=["52100"])
    pulse_info: UrlReputationPulseInfo | None = None
    region: str | None = OutputField(example_values=["52"])
    sections: list[str] | None = OutputField(example_values=["http_scans"])
    subdivision: str | None = OutputField(example_values=["AR"])
    type: str | None = OutputField(example_values=["url"])
    type_title: str | None = OutputField(example_values=["URL"])
    url_list: list[UrlReputationURLRecord] | None = None
    whois: str | None = None


class GetPulsesOutput(PermissiveActionOutput):
    tlp: str | None = OutputField(example_values=["white"], alias="TLP")
    adversary: str | None = None
    author: GetPulsesPulseAuthor | None = None
    author_name: str | None = OutputField(example_values=["testuser"])
    created: str | None = OutputField(example_values=["2020-08-12T08:25:15.045000"])
    description: str | None = None
    groups: list[GetPulsesGroups] | None = None
    id: str | None = OutputField(example_values=["609b993612f19fdbd8efd74b"])
    in_group: bool | None = None
    indicators: list[Indicators] | None = None
    is_subscribing: str | None = None
    malware_families: list[str] | None = OutputField(example_values=["Bots"])
    modified: str | None = OutputField(example_values=["2021-09-21T01:18:17.771000"])
    name: str | None = OutputField(example_values=["C2 IP Addresses"])
    public: int | None = OutputField(example_values=[0])
    revision: int | None = OutputField(example_values=[2])
