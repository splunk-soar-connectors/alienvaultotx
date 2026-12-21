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

from soar_sdk.action_results import OutputField

from .vendor_section import VendorSection


class BaseIndicator(VendorSection):
    access_reason: str | None = None
    access_type: str | None = OutputField(example_values=["public"])
    content: str | None = None
    description: str | None = None
    id: int | None = OutputField(example_values=[12915])
    indicator: str | None = OutputField(example_values=["test.abc.com"])
    title: str | None = None
    type: str | None = OutputField(example_values=["domain"])


class Detections(VendorSection):
    avast: str | None = None
    avg: str | None = None
    clamav: str | None = None
    msdefender: str | None = OutputField(example_values=["SLFPER:MSIL/AsmblyLoadInvoke"])


class IndicatorDetail(VendorSection):
    date: str | None = OutputField(example_values=["2023-03-24T09:34:21"])
    datetime_int: int | None = OutputField(example_values=[1679650461])
    detections: Detections | None = None
    hash: str | None = OutputField(example_values=["f4f54c91ba0044c130845df2f0baff0ea6ad578bdf2eab5d1074b30201dd4a5a"])
    key: str | None = OutputField(example_values=["80 body"])
    name: str | None = OutputField(example_values=["80 Body"])
    value: str | None = OutputField(example_values=[" html body You are being  a href= http://rgho.st/ redirected /a . /body /html "])


class FalsePositive(VendorSection):
    assessment: str | None = OutputField(example_values=["accepted"])
    assessment_date: str | None = OutputField(example_values=["2021-05-19T15:37:54.331000"])
    report_date: str | None = OutputField(example_values=["2021-05-01T10:55:33.601000"])


class PassiveDns(VendorSection):
    address: str | None = OutputField(example_values=["172.67.212.239"])
    asn: str | None = OutputField(example_values=["AS13335 cloudflare"])
    asset_type: str | None = OutputField(example_values=["hostname"])
    first: str | None = OutputField(example_values=["2022-11-29T13:14:41"])
    flag_title: str | None = OutputField(example_values=["United States"])
    flag_url: str | None = OutputField(example_values=["assets/images/flags/us.png"])
    hostname: str | None = OutputField(example_values=["ar.test.net"])
    indicator_link: str | None = OutputField(example_values=["/indicator/hostname/ar.test.net"])
    last: str | None = OutputField(example_values=["2022-11-29T13:14:43"])
    record_type: str | None = OutputField(example_values=["A"])


class AttackIds(VendorSection):
    display_name: str | None = OutputField(example_values=["T1112 - Modify Registry"])
    id: str | None = OutputField(example_values=["T1112"])
    name: str | None = OutputField(example_values=["Modify Registry"])


class PulseAuthor(VendorSection):
    avatar_url: str | None = OutputField(example_values=["https://otx.alienvault.com/static/img/default.png"], cef_types=["url"])
    id: str | None = OutputField(example_values=["72286"])
    is_following: bool | None = None
    is_subscribed: bool | None = None
    username: str | None = OutputField(example_values=["testuser"], cef_types=["user name"])


class Groups(VendorSection):
    id: int | None = OutputField(example_values=[76])
    name: str | None = OutputField(example_values=["Test Group"])


class IndicatorTypeCounts(VendorSection):
    cidr: int | None = OutputField(example_values=[11], alias="CIDR")
    cve: int | None = OutputField(example_values=[1], alias="CVE")
    filehash_md5: int | None = OutputField(example_values=[2], alias="FileHash-MD5")
    filehash_sha1: int | None = OutputField(example_values=[16], alias="FileHash-SHA1")
    filehash_sha256: int | None = OutputField(example_values=[19], alias="FileHash-SHA256")
    filepath: int | None = OutputField(example_values=[4], alias="FilePath")
    ipv4: int | None = OutputField(example_values=[1], alias="IPv4")
    ipv6: int | None = OutputField(example_values=[24], alias="IPv6")
    mutex: int | None = OutputField(example_values=[1], alias="Mutex")
    sslcertfingerprint: int | None = OutputField(example_values=[56], alias="SSLCertFingerprint")
    uri: int | None = OutputField(example_values=[15], alias="URI")
    url: int | None = OutputField(example_values=[7637], alias="URL")
    domain: int | None = OutputField(example_values=[1])
    email: int | None = OutputField(example_values=[1])
    hostname: int | None = OutputField(example_values=[2])


class MalwareFamilies(VendorSection):
    display_name: str | None = OutputField(example_values=["Win.Exploit.EternalBlue-6320312-0"])
    id: str | None = OutputField(example_values=["Win.Exploit.EternalBlue-6320312-0"])
    target: str | None = None


class ObservationGroups(VendorSection):
    id: int | None = OutputField(example_values=[76])
    name: str | None = OutputField(example_values=["Test Group"])
    pulse_key: str | None = OutputField(example_values=["5acb6b8541e3db16f39e7948"])


class ObservationIndicatorTypeCounts(VendorSection):
    cve: int | None = OutputField(example_values=[1], alias="CVE")
    filehash_md5: int | None = OutputField(example_values=[2], alias="FileHash-MD5")
    filehash_sha1: int | None = OutputField(example_values=[16], alias="FileHash-SHA1")
    filehash_sha256: int | None = OutputField(example_values=[19], alias="FileHash-SHA256")
    ipv4: int | None = OutputField(example_values=[1], alias="IPv4")
    url: int | None = OutputField(example_values=[7637], alias="URL")
    domain: int | None = OutputField(example_values=[1])
    email: int | None = OutputField(example_values=[1])
    hostname: int | None = OutputField(example_values=[2])


class Observation(VendorSection):
    adversary: str | None = None
    author_id: int | None = OutputField(example_values=[72286])
    author_name: str | None = OutputField(example_values=["testuser"])
    avatar_url: str | None = OutputField(example_values=["https://otx.alienvault.com/static/img/default.png"], cef_types=["url"])
    cloned_from: str | None = None
    comment_count: int | None = OutputField(example_values=[0])
    created: str | None = OutputField(example_values=["2018-11-16T10:09:40.651000"])
    description: str | None = None
    downvotes_count: int | None = OutputField(example_values=[0])
    export_count: int | None = OutputField(example_values=[0])
    follower_count: int | None = OutputField(example_values=[0])
    groups: list[ObservationGroups] | None = None
    id: str | None = OutputField(example_values=["5bee976469f69766b39391a4"])
    indicator_type_counts: ObservationIndicatorTypeCounts | None = None
    is_following: int | None = OutputField(example_values=[0])
    is_subscribed: int | None = OutputField(example_values=[0])
    is_subscribing: str | None = None
    locked: int | None = OutputField(example_values=[0])
    modified: str | None = OutputField(example_values=["2018-11-16T10:09:40.651000"])
    name: str | None = OutputField(example_values=["Test Pulse"])
    public: int | None = OutputField(example_values=[1])
    pulse_source: str | None = OutputField(example_values=["api"])
    references: str | None = OutputField(example_values=["http://www.test-traffic-analysis.net/2016/04/27/index2.html"], cef_types=["url"])
    revision: int | None = OutputField(example_values=[1])
    subscriber_count: int | None = OutputField(example_values=[0])
    tags: str | None = OutputField(example_values=["botnet"])
    tlp: str | None = OutputField(example_values=["green"])
    upvotes_count: int | None = OutputField(example_values=[0])
    user_subscriber_count: int | None = OutputField(example_values=[2])
    validator_count: int | None = OutputField(example_values=[0])
    vote: int | None = OutputField(example_values=[0])
    votes_count: int | None = OutputField(example_values=[0])


class ReputationPulse(VendorSection):
    tlp: str | None = OutputField(example_values=["green"], alias="TLP")
    adversary: str | None = None
    attack_ids: list[AttackIds] | None = None
    author: PulseAuthor | None = None
    cloned_from: str | None = None
    comment_count: int | None = OutputField(example_values=[0])
    created: str | None = OutputField(example_values=["2018-11-16T10:09:40.651000"])
    description: str | None = None
    downvotes_count: int | None = OutputField(example_values=[0])
    export_count: int | None = OutputField(example_values=[0])
    follower_count: int | None = OutputField(example_values=[0])
    groups: list[Groups] | None = None
    id: str | None = OutputField(example_values=["5bee976469f69766b39391a4"], cef_types=["otx pulse id"])
    in_group: bool | None = None
    indicator_count: int | None = OutputField(example_values=[2])
    indicator_type_counts: IndicatorTypeCounts | None = None
    is_author: bool | None = None
    is_following: int | None = OutputField(example_values=[0])
    is_modified: bool | None = None
    is_subscribing: str | None = None
    locked: bool | None = None
    malware_families: list[MalwareFamilies] | None = None
    modified: str | None = OutputField(example_values=["2018-11-16T10:09:40.651000"])
    modified_text: str | None = OutputField(example_values=["129 days ago"])
    name: str | None = OutputField(example_values=["Test Pulse"])
    observation: Observation | None = None
    public: int | None = OutputField(example_values=[1])
    pulse_source: str | None = OutputField(example_values=["api"])
    references: list[str] | None = OutputField(example_values=["http://www.test-traffic-analysis.net/2016/04/27/index2.html"], cef_types=["url"])
    related_indicator_is_active: int | None = OutputField(example_values=[1])
    related_indicator_type: str | None = OutputField(example_values=["domain"])
    subscriber_count: int | None = OutputField(example_values=[2])
    tags: list[str] | None = OutputField(example_values=["botnet"])
    threat_hunter_has_agents: int | None = OutputField(example_values=[1])
    threat_hunter_scannable: bool | None = None
    upvotes_count: int | None = OutputField(example_values=[0])
    validator_count: int | None = OutputField(example_values=[0])
    vote: int | None = OutputField(example_values=[0])
    votes_count: int | None = OutputField(example_values=[0])


class PulseInfo(VendorSection):
    count: int | None = OutputField(example_values=[50])
    pulses: list[ReputationPulse] | None = None
    references: list[str] | None = OutputField(example_values=["http://www.test-traffic-analysis.net/2016/04/27/index2.html"], cef_types=["url"])


class Related(VendorSection):
    domain: str | None = OutputField(example_values=["afefelov.com"])
    related: str | None = OutputField(example_values=["abuse@regtime.net"])
    related_type: str | None = OutputField(example_values=["email"])


class Urlworker(VendorSection):
    http_code: int | None = OutputField(example_values=[503])
    ip: str | None = OutputField(example_values=["104.21.50.229"])


class Result(VendorSection):
    urlworker: Urlworker | None = None


class URLRecord(VendorSection):
    date: str | None = OutputField(example_values=["2023-03-29T22:31:52"])
    domain: str | None = OutputField(example_values=["test.net"])
    encoded: str | None = OutputField(example_values=["http%3A//test.net/download/54999299/e3938a44c9bddc709e770a01a70c4388640da827/"])
    hostname: str | None = OutputField(example_values=["test.net"])
    httpcode: int | None = OutputField(example_values=[503])
    result: Result | None = None
    url: str | None = OutputField(example_values=["http://test.net/download/54999299/e3938a44c9bddc709e770a01a70c4388640da827/"])


class Validation(VendorSection):
    message: str | None = OutputField(example_values=["Rank: #29"])
    name: str | None = OutputField(example_values=["Popular Domain"])
    source: str | None = OutputField(example_values=["Test"])


class IpReputationBaseIndicator(VendorSection):
    access_reason: str | None = None
    access_type: str | None = OutputField(example_values=["public"])
    content: str | None = None
    description: str | None = None
    id: int | None = OutputField(example_values=[1660836073])
    indicator: str | None = OutputField(example_values=["8.8.8.8"], cef_types=["ip"])
    title: str | None = None
    type: str | None = OutputField(example_values=["IPv4"])


class IndicatorDetailDetections(VendorSection):
    avast: str | None = OutputField(example_values=["Win32:Sinowal-GB\\ [Trj]"])
    avg: str | None = None
    clamav: str | None = OutputField(example_values=["Win.Downloader.50691-1"])
    msdefender: str | None = OutputField(example_values=["Worm:Win32/VB"])


class IpReputationIndicatorDetail(VendorSection):
    date: str | None = OutputField(example_values=["2017-10-21T18:02:19"])
    datetime_int: int | None = OutputField(example_values=[1508608939])
    detections: IndicatorDetailDetections | None = None
    hash: str | None = OutputField(example_values=["0b4d4a7c35a185680bc5102bdd98218297e2cdf0a552bde10e377345f3622c1c"])
    key: str | None = OutputField(example_values=["443 body"])
    name: str | None = OutputField(example_values=["443 Body"])
    value: str | None = OutputField(
        example_values=[
            " HTML HEAD meta http equiv= content type  content= text/html charset=utf 8 TITLE 301 Moved /TITLE /HEAD BODY H1 301 Moved /H1 The document has moved A HREF= http://www.google.com/ here /A . /BODY /HTML "
        ]
    )


class IpReputationPassiveDns(VendorSection):
    address: str | None = OutputField(example_values=["8.8.8.8"])
    asn: str | None = OutputField(example_values=["AS15169 google llc"])
    asset_type: str | None = OutputField(example_values=["hostname"])
    first: str | None = OutputField(example_values=["2023-03-29T19:40:09"])
    flag_title: str | None = OutputField(example_values=["United States"])
    flag_url: str | None = OutputField(example_values=["assets/images/flags/us.png"])
    hostname: str | None = OutputField(example_values=["test.domain13.yulua.com"])
    indicator_link: str | None = OutputField(example_values=["/indicator/hostname/test.domain13.yulua.com"])
    last: str | None = OutputField(example_values=["2023-03-29T19:40:09"])
    record_type: str | None = OutputField(example_values=["A"])


class ReputationPulseAttackIds(VendorSection):
    display_name: str | None = OutputField(example_values=["T1547 - Boot or Logon Autostart Execution"])
    id: str | None = OutputField(example_values=["T1547"])
    name: str | None = OutputField(example_values=["Boot or Logon Autostart Execution"])


class ReputationPulsePulseAuthor(VendorSection):
    avatar_url: str | None = OutputField(example_values=["https://otx.alienvault.com/static/img/default.png"], cef_types=["url"])
    id: str | None = OutputField(example_values=["71738"])
    is_following: bool | None = None
    is_subscribed: bool | None = None
    username: str | None = OutputField(example_values=["testuser"], cef_types=["user name", "email"])


class ReputationPulseGroups(VendorSection):
    id: int | None = OutputField(example_values=[551])
    name: str | None = OutputField(example_values=["Test Group"])


class ReputationPulseIndicatorTypeCounts(VendorSection):
    cidr: int | None = OutputField(example_values=[1], alias="CIDR")
    cve: int | None = OutputField(example_values=[1], alias="CVE")
    filehash_imphash: int | None = OutputField(example_values=[1], alias="FileHash-IMPHASH")
    filehash_md5: int | None = OutputField(example_values=[28], alias="FileHash-MD5")
    filehash_pehash: int | None = OutputField(example_values=[1], alias="FileHash-PEHASH")
    filehash_sha1: int | None = OutputField(example_values=[16], alias="FileHash-SHA1")
    filehash_sha256: int | None = OutputField(example_values=[19], alias="FileHash-SHA256")
    filepath: int | None = OutputField(example_values=[1], alias="FilePath")
    ipv4: int | None = OutputField(example_values=[218], alias="IPv4")
    ipv6: int | None = OutputField(example_values=[1038], alias="IPv6")
    mutex: int | None = OutputField(example_values=[1], alias="Mutex")
    sslcertfingerprint: int | None = OutputField(example_values=[1], alias="SSLCertFingerprint")
    url: int | None = OutputField(example_values=[458], alias="URL")
    domain: int | None = OutputField(example_values=[279])
    email: int | None = OutputField(example_values=[5])
    hostname: int | None = OutputField(example_values=[159])


class ReputationPulseObservationGroups(VendorSection):
    id: int | None = OutputField(example_values=[551])
    name: str | None = OutputField(example_values=["Test Group"])
    pulse_key: str | None = OutputField(example_values=["5c745e94f481ce6acbc4be23"])


class ReputationPulseObservationIndicatorTypeCounts(VendorSection):
    cidr: int | None = OutputField(example_values=[1], alias="CIDR")
    cve: int | None = OutputField(example_values=[1], alias="CVE")
    filehash_imphash: int | None = OutputField(example_values=[1], alias="FileHash-IMPHASH")
    filehash_md5: int | None = OutputField(example_values=[28], alias="FileHash-MD5")
    filehash_pehash: int | None = OutputField(example_values=[1], alias="FileHash-PEHASH")
    filehash_sha1: int | None = OutputField(example_values=[16], alias="FileHash-SHA1")
    filehash_sha256: int | None = OutputField(example_values=[19], alias="FileHash-SHA256")
    filepath: int | None = OutputField(example_values=[1], alias="FilePath")
    ipv4: int | None = OutputField(example_values=[218], alias="IPv4")
    mutex: int | None = OutputField(example_values=[1], alias="Mutex")
    url: int | None = OutputField(example_values=[458], alias="URL")
    domain: int | None = OutputField(example_values=[279])
    email: int | None = OutputField(example_values=[5])
    hostname: int | None = OutputField(example_values=[159])


class ReputationPulseObservation(VendorSection):
    adversary: str | None = None
    author_id: int | None = OutputField(example_values=[71738])
    author_name: str | None = OutputField(example_values=["testuser"], cef_types=["email"])
    avatar_url: str | None = OutputField(example_values=["https://otx.alienvault.com/static/img/default.png"], cef_types=["url"])
    cloned_from: str | None = None
    comment_count: int | None = OutputField(example_values=[0])
    created: str | None = OutputField(example_values=["2019-03-07T20:19:25.433000"])
    description: str | None = OutputField(example_values=["Malware (Multiple Threats)"])
    downvotes_count: int | None = OutputField(example_values=[0])
    export_count: int | None = OutputField(example_values=[3])
    follower_count: int | None = OutputField(example_values=[0])
    groups: list[ReputationPulseObservationGroups] | None = None
    id: str | None = OutputField(example_values=["5c817ccdecee431c36b22b7d"])
    indicator_type_counts: ReputationPulseObservationIndicatorTypeCounts | None = None
    industries: str | None = OutputField(example_values=["public sector"])
    is_following: int | None = OutputField(example_values=[0])
    is_subscribed: int | None = OutputField(example_values=[0])
    is_subscribing: str | None = None
    locked: int | None = OutputField(example_values=[0])
    modified: str | None = OutputField(example_values=["2019-03-07T20:19:25.433000"])
    name: str | None = OutputField(example_values=["Malware (Multiple Threats)"])
    public: int | None = OutputField(example_values=[1])
    pulse_source: str | None = OutputField(example_values=["web"])
    references: str | None = OutputField(example_values=["Emotet_IOCs_2-25-19.csv"], cef_types=["url"])
    revision: int | None = OutputField(example_values=[1])
    subscriber_count: int | None = OutputField(example_values=[5])
    tags: str | None = OutputField(example_values=["Emotet"])
    targeted_countries: str | None = OutputField(example_values=["United States"])
    tlp: str | None = OutputField(example_values=["white"])
    upvotes_count: int | None = OutputField(example_values=[0])
    user_subscriber_count: int | None = OutputField(example_values=[42])
    validator_count: int | None = OutputField(example_values=[0])
    vote: int | None = OutputField(example_values=[0])
    votes_count: int | None = OutputField(example_values=[0])


class PulseInfoReputationPulse(VendorSection):
    tlp: str | None = OutputField(example_values=["white"], alias="TLP")
    adversary: str | None = None
    attack_ids: list[ReputationPulseAttackIds] | None = None
    author: ReputationPulsePulseAuthor | None = None
    cloned_from: str | None = None
    comment_count: int | None = OutputField(example_values=[0])
    created: str | None = OutputField(example_values=["2019-03-07T20:19:25.433000"])
    description: str | None = OutputField(example_values=["Malware (Multiple Threats)"])
    downvotes_count: int | None = OutputField(example_values=[0])
    export_count: int | None = OutputField(example_values=[3])
    follower_count: int | None = OutputField(example_values=[0])
    groups: list[ReputationPulseGroups] | None = None
    id: str | None = OutputField(example_values=["5bee976469f69766b39391a4"], cef_types=["otx pulse id"])
    in_group: bool | None = None
    indicator_count: int | None = OutputField(example_values=[1182])
    indicator_type_counts: ReputationPulseIndicatorTypeCounts | None = None
    industries: list[str] | None = OutputField(example_values=["public sector"])
    is_author: bool | None = None
    is_following: int | None = OutputField(example_values=[0])
    is_modified: bool | None = None
    is_subscribing: str | None = None
    locked: bool | None = None
    modified: str | None = OutputField(example_values=["2019-03-07T20:19:25.433000"])
    modified_text: str | None = OutputField(example_values=["17 days ago"])
    name: str | None = OutputField(example_values=["Malware (Multiple Threats)"])
    observation: ReputationPulseObservation | None = None
    public: int | None = OutputField(example_values=[1])
    pulse_source: str | None = OutputField(example_values=["web"])
    references: list[str] | None = OutputField(example_values=["Emotet_IOCs_2-25-19.csv"], cef_types=["url"])
    related_indicator_is_active: int | None = OutputField(example_values=[0])
    related_indicator_type: str | None = OutputField(example_values=["IPv4"])
    subscriber_count: int | None = OutputField(example_values=[47])
    tags: list[str] | None = OutputField(example_values=["Emotet"])
    targeted_countries: list[str] | None = OutputField(example_values=["United States"])
    threat_hunter_has_agents: int | None = OutputField(example_values=[1])
    threat_hunter_scannable: bool | None = None
    upvotes_count: int | None = OutputField(example_values=[0])
    validator_count: int | None = OutputField(example_values=[0])
    vote: int | None = OutputField(example_values=[0])
    votes_count: int | None = OutputField(example_values=[0])


class IpReputationPulseInfo(VendorSection):
    count: int | None = OutputField(example_values=[5])
    pulses: list[PulseInfoReputationPulse] | None = None
    references: list[str] | None = OutputField(example_values=["Emotet_IOCs_2-25-19.csv"], cef_types=["url"])


class ResultUrlworker(VendorSection):
    http_code: int | None = OutputField(example_values=[200])
    ip: str | None = OutputField(example_values=["8.8.8.8"])


class URLRecordResult(VendorSection):
    urlworker: ResultUrlworker | None = None


class IpReputationURLRecord(VendorSection):
    date: str | None = OutputField(example_values=["2023-03-29T19:27:54"])
    domain: str | None = OutputField(example_values=["yulua.com"])
    encoded: str | None = OutputField(example_values=["https%3A//test.domain13.yulua.com/"])
    hostname: str | None = OutputField(example_values=["test.domain13.yulua.com"])
    httpcode: int | None = OutputField(example_values=[200])
    result: URLRecordResult | None = None
    url: str | None = OutputField(example_values=["https://test.domain13.yulua.com/"])


class FileReputationBaseIndicator(VendorSection):
    access_reason: str | None = None
    access_type: str | None = OutputField(example_values=["public"])
    content: str | None = None
    description: str | None = None
    id: int | None = OutputField(example_values=[545])
    indicator: str | None = OutputField(example_values=["c6966d9557a9d5ffbbcd7866d45eddff30a9fd99"], cef_types=["hash", "sha1", "md5", "sha256"])
    title: str | None = None
    type: str | None = OutputField(example_values=["FileHash-SHA1"])


class PulseInfoReputationPulseAttackIds(VendorSection):
    display_name: str | None = OutputField(example_values=["T1012 - Query Registry"])
    id: str | None = OutputField(example_values=["T1012"])
    name: str | None = OutputField(example_values=["Query Registry"])


class PulseInfoReputationPulsePulseAuthor(VendorSection):
    avatar_url: str | None = OutputField(
        example_values=["https://otx20-web.teststorage.com/media/avatars/user_2/resized/80/avatar_c26be60cfd.png"], cef_types=["url"]
    )
    id: str | None = OutputField(example_values=["2"])
    is_following: bool | None = None
    is_subscribed: bool | None = None
    username: str | None = OutputField(example_values=["testuser"], cef_types=["user name"])


class PulseInfoReputationPulseIndicatorTypeCounts(VendorSection):
    cidr: int | None = OutputField(example_values=[2], alias="CIDR")
    cve: int | None = OutputField(example_values=[2], alias="CVE")
    filehash_imphash: int | None = OutputField(example_values=[3], alias="FileHash-IMPHASH")
    filehash_md5: int | None = OutputField(example_values=[28], alias="FileHash-MD5")
    filehash_sha1: int | None = OutputField(example_values=[4], alias="FileHash-SHA1")
    filehash_sha256: int | None = OutputField(example_values=[112], alias="FileHash-SHA256")
    ipv4: int | None = OutputField(example_values=[10], alias="IPv4")
    sslcertfingerprint: int | None = OutputField(example_values=[1], alias="SSLCertFingerprint")
    url: int | None = OutputField(example_values=[34], alias="URL")
    yara: int | None = OutputField(example_values=[39], alias="YARA")
    domain: int | None = OutputField(example_values=[3])
    email: int | None = OutputField(example_values=[2])
    hostname: int | None = OutputField(example_values=[1])


class ReputationPulseMalwareFamilies(VendorSection):
    display_name: str | None = OutputField(example_values=["SUNBURST"])
    id: str | None = OutputField(example_values=["SUNBURST"])
    target: str | None = None


class PulseInfoReputationPulseObservationGroups(VendorSection):
    id: int | None = OutputField(example_values=[76])
    name: str | None = OutputField(example_values=["Test Group"])
    pulse_key: str | None = OutputField(example_values=["581bb4626545b37648d3487b"])


class PulseInfoReputationPulseObservationIndicatorTypeCounts(VendorSection):
    cidr: int | None = OutputField(example_values=[2], alias="CIDR")
    cve: int | None = OutputField(example_values=[2], alias="CVE")
    filehash_md5: int | None = OutputField(example_values=[28], alias="FileHash-MD5")
    filehash_sha1: int | None = OutputField(example_values=[4], alias="FileHash-SHA1")
    filehash_sha256: int | None = OutputField(example_values=[112], alias="FileHash-SHA256")
    ipv4: int | None = OutputField(example_values=[10], alias="IPv4")
    url: int | None = OutputField(example_values=[34], alias="URL")
    yara: int | None = OutputField(example_values=[39], alias="YARA")
    domain: int | None = OutputField(example_values=[3])
    email: int | None = OutputField(example_values=[2])
    hostname: int | None = OutputField(example_values=[1])


class PulseInfoReputationPulseObservation(VendorSection):
    adversary: str | None = OutputField(example_values=["Cleaver"])
    author_id: int | None = OutputField(example_values=[2])
    author_name: str | None = OutputField(example_values=["testuser"])
    avatar_url: str | None = OutputField(
        example_values=["https://otx20-web.teststorage.com/media/avatars/user_2/resized/80/avatar_c26be60cfd.png"], cef_types=["url"]
    )
    cloned_from: str | None = None
    comment_count: int | None = OutputField(example_values=[0])
    created: str | None = OutputField(example_values=["2014-12-12T19:17:33.690000"])
    description: str | None = None
    downvotes_count: int | None = OutputField(example_values=[0])
    export_count: int | None = OutputField(example_values=[24])
    follower_count: int | None = OutputField(example_values=[0])
    groups: list[PulseInfoReputationPulseObservationGroups] | None = None
    id: str | None = OutputField(example_values=["548b3f4d11d40843c065f6f2"])
    indicator_type_counts: PulseInfoReputationPulseObservationIndicatorTypeCounts | None = None
    is_following: int | None = OutputField(example_values=[0])
    is_subscribed: int | None = OutputField(example_values=[0])
    is_subscribing: str | None = None
    locked: int | None = OutputField(example_values=[0])
    modified: str | None = OutputField(example_values=["2017-08-24T10:52:58.498000"])
    name: str | None = OutputField(example_values=["Bots, Machines, and the Matrix"])
    public: int | None = OutputField(example_values=[1])
    pulse_source: str | None = OutputField(example_values=["web"])
    references: str | None = OutputField(example_values=["http://www.test-traffic-analysis.net/2016/04/27/index2.html"], cef_types=["url"])
    revision: int | None = OutputField(example_values=[1])
    subscriber_count: int | None = OutputField(example_values=[41])
    tags: str | None = OutputField(example_values=["Iran"])
    tlp: str | None = OutputField(example_values=["green"])
    upvotes_count: int | None = OutputField(example_values=[0])
    user_subscriber_count: int | None = OutputField(example_values=[77908])
    validator_count: int | None = OutputField(example_values=[0])
    vote: int | None = OutputField(example_values=[0])
    votes_count: int | None = OutputField(example_values=[0])


class FileReputationPulseInfoReputationPulse(VendorSection):
    tlp: str | None = OutputField(example_values=["green"], alias="TLP")
    adversary: str | None = OutputField(example_values=["Cleaver"])
    attack_ids: list[PulseInfoReputationPulseAttackIds] | None = None
    author: PulseInfoReputationPulsePulseAuthor | None = None
    cloned_from: str | None = None
    comment_count: int | None = OutputField(example_values=[0])
    created: str | None = OutputField(example_values=["2014-12-12T19:17:33.690000"])
    description: str | None = None
    downvotes_count: int | None = OutputField(example_values=[0])
    export_count: int | None = OutputField(example_values=[24])
    follower_count: int | None = OutputField(example_values=[0])
    groups: list[Groups] | None = None
    id: str | None = OutputField(example_values=["5bee976469f69766b39391a4"], cef_types=["otx pulse id"])
    in_group: bool | None = None
    indicator_count: int | None = OutputField(example_values=[72])
    indicator_type_counts: PulseInfoReputationPulseIndicatorTypeCounts | None = None
    is_author: bool | None = None
    is_following: int | None = OutputField(example_values=[0])
    is_modified: bool | None = None
    is_subscribing: str | None = None
    locked: bool | None = None
    malware_families: list[ReputationPulseMalwareFamilies] | None = None
    modified: str | None = OutputField(example_values=["2017-08-24T10:52:58.498000"])
    modified_text: str | None = OutputField(example_values=["578 days ago"])
    name: str | None = OutputField(example_values=["Bots, Machines, and the Matrix"], cef_types=["md5"])
    observation: PulseInfoReputationPulseObservation | None = None
    public: int | None = OutputField(example_values=[1])
    pulse_source: str | None = OutputField(example_values=["web"])
    references: list[str] | None = OutputField(example_values=["http://www.test-traffic-analysis.net/2016/04/27/index2.html"], cef_types=["url"])
    related_indicator_is_active: int | None = OutputField(example_values=[1])
    related_indicator_type: str | None = OutputField(example_values=["FileHash-SHA1"])
    subscriber_count: int | None = OutputField(example_values=[77949])
    tags: list[str] | None = OutputField(example_values=["Iran"])
    threat_hunter_has_agents: int | None = OutputField(example_values=[1])
    threat_hunter_scannable: bool | None = None
    upvotes_count: int | None = OutputField(example_values=[0])
    validator_count: int | None = OutputField(example_values=[0])
    vote: int | None = OutputField(example_values=[0])
    votes_count: int | None = OutputField(example_values=[0])


class FileReputationPulseInfo(VendorSection):
    count: int | None = OutputField(example_values=[1])
    pulses: list[FileReputationPulseInfoReputationPulse] | None = None
    references: list[str] | None = OutputField(example_values=["http://www.test-traffic-analysis.net/2016/04/27/index2.html"], cef_types=["url"])


class UrlReputationBaseIndicator(VendorSection):
    access_reason: str | None = None
    access_type: str | None = OutputField(example_values=["public"])
    content: str | None = None
    description: str | None = None
    id: int | None = OutputField(example_values=[1659197884])
    indicator: str | None = OutputField(example_values=["http://190.191.218.44:80"], cef_types=["url"])
    title: str | None = None
    type: str | None = OutputField(example_values=["URL"])


class UrlReputationPulseInfoReputationPulsePulseAuthor(VendorSection):
    avatar_url: str | None = OutputField(
        example_values=["https://otx20-web.teststorage.com/media/avatars/user_24260/resized/80/avatar_c26be60cfd.png"], cef_types=["url"]
    )
    id: str | None = OutputField(example_values=["24260"])
    is_following: bool | None = None
    is_subscribed: bool | None = None
    username: str | None = OutputField(example_values=["testuser"], cef_types=["user name"])


class UrlReputationPulseInfoReputationPulseIndicatorTypeCounts(VendorSection):
    filehash_md5: int | None = OutputField(example_values=[362], alias="FileHash-MD5")
    filehash_sha1: int | None = OutputField(example_values=[3], alias="FileHash-SHA1")
    filehash_sha256: int | None = OutputField(example_values=[183], alias="FileHash-SHA256")
    ipv4: int | None = OutputField(example_values=[125], alias="IPv4")
    url: int | None = OutputField(example_values=[128], alias="URL")
    domain: int | None = OutputField(example_values=[107])
    email: int | None = OutputField(example_values=[1])
    hostname: int | None = OutputField(example_values=[37])


class UrlReputationPulseInfoReputationPulseObservation(VendorSection):
    adversary: str | None = None
    author_id: int | None = OutputField(example_values=[24260])
    author_name: str | None = OutputField(example_values=["testuser"])
    avatar_url: str | None = OutputField(
        example_values=["https://otx20-web.teststorage.com/media/avatars/user_24260/resized/80/avatar_c26be60cfd.png"], cef_types=["url"]
    )
    cloned_from: str | None = None
    comment_count: int | None = OutputField(example_values=[0])
    created: str | None = OutputField(example_values=["2019-03-07T09:11:58.060000"])
    description: str | None = OutputField(example_values=["201 DOC\n154 Payload\n128 C2"])
    downvotes_count: int | None = OutputField(example_values=[0])
    export_count: int | None = OutputField(example_values=[4])
    follower_count: int | None = OutputField(example_values=[0])
    id: str | None = OutputField(example_values=["5c80e05e84370f7f9f6221d2"])
    indicator_type_counts: UrlReputationPulseInfoReputationPulseIndicatorTypeCounts | None = None
    is_following: int | None = OutputField(example_values=[0])
    is_subscribed: int | None = OutputField(example_values=[0])
    is_subscribing: str | None = None
    locked: int | None = OutputField(example_values=[0])
    modified: str | None = OutputField(example_values=["2019-03-07T09:22:30.891000"])
    name: str | None = OutputField(example_values=["Emotet 05/03/2019"])
    public: int | None = OutputField(example_values=[1])
    pulse_source: str | None = OutputField(example_values=["web"])
    references: str | None = OutputField(example_values=["https://test.abc.com/status/1098448852380725248"], cef_types=["url"])
    revision: int | None = OutputField(example_values=[1])
    subscriber_count: int | None = OutputField(example_values=[8])
    tlp: str | None = OutputField(example_values=["white"])
    upvotes_count: int | None = OutputField(example_values=[0])
    user_subscriber_count: int | None = OutputField(example_values=[358])
    validator_count: int | None = OutputField(example_values=[0])
    vote: int | None = OutputField(example_values=[0])
    votes_count: int | None = OutputField(example_values=[0])


class UrlReputationPulseInfoReputationPulse(VendorSection):
    tlp: str | None = OutputField(example_values=["white"], alias="TLP")
    adversary: str | None = None
    author: UrlReputationPulseInfoReputationPulsePulseAuthor | None = None
    cloned_from: str | None = None
    comment_count: int | None = OutputField(example_values=[0])
    created: str | None = OutputField(example_values=["2019-03-07T09:11:58.060000"])
    description: str | None = OutputField(example_values=["201 DOC\n154 Payload\n128 C2"])
    downvotes_count: int | None = OutputField(example_values=[0])
    export_count: int | None = OutputField(example_values=[4])
    follower_count: int | None = OutputField(example_values=[0])
    id: str | None = OutputField(example_values=["5bee976469f69766b39391a4"], cef_types=["otx pulse id"])
    in_group: bool | None = None
    indicator_count: int | None = OutputField(example_values=[615])
    indicator_type_counts: UrlReputationPulseInfoReputationPulseIndicatorTypeCounts | None = None
    is_author: bool | None = None
    is_following: int | None = OutputField(example_values=[0])
    is_modified: bool | None = None
    is_subscribing: str | None = None
    locked: bool | None = None
    modified: str | None = OutputField(example_values=["2019-03-07T09:22:30.891000"])
    modified_text: str | None = OutputField(example_values=["13 days ago"])
    name: str | None = OutputField(example_values=["Emotet 05/03/2019"])
    observation: UrlReputationPulseInfoReputationPulseObservation | None = None
    public: int | None = OutputField(example_values=[1])
    pulse_source: str | None = OutputField(example_values=["web"])
    references: list[str] | None = OutputField(example_values=["https://test.abc.com/status/1098448852380725248"], cef_types=["url"])
    related_indicator_is_active: int | None = OutputField(example_values=[1])
    related_indicator_type: str | None = OutputField(example_values=["URL"])
    subscriber_count: int | None = OutputField(example_values=[366])
    threat_hunter_has_agents: int | None = OutputField(example_values=[1])
    threat_hunter_scannable: bool | None = None
    upvotes_count: int | None = OutputField(example_values=[0])
    validator_count: int | None = OutputField(example_values=[0])
    vote: int | None = OutputField(example_values=[0])
    votes_count: int | None = OutputField(example_values=[0])


class Alienvault(VendorSection):
    unique_indicators: int | None = OutputField(example_values=[0])


class Other(VendorSection):
    unique_indicators: int | None = OutputField(example_values=[2200])


class PulseInfoRelated(VendorSection):
    alienvault: Alienvault | None = None
    other: Other | None = None


class UrlReputationPulseInfo(VendorSection):
    count: int | None = OutputField(example_values=[7])
    pulses: list[UrlReputationPulseInfoReputationPulse] | None = None
    references: list[str] | None = OutputField(example_values=["https://test.abc.com/status/1098448852380725248"], cef_types=["url"])
    related: PulseInfoRelated | None = None


class Safebrowsing(VendorSection):
    response_code: int | None = OutputField(example_values=[0])


class HttpResponse(VendorSection):
    accept_ranges: str | None = OutputField(example_values=["bytes"], alias="ACCEPT-RANGES")
    connection: str | None = OutputField(example_values=["close"], alias="CONNECTION")
    content_encoding: str | None = OutputField(example_values=["gzip"], alias="CONTENT-ENCODING")
    content_length: str | None = OutputField(example_values=["14620"], alias="CONTENT-LENGTH")
    content_type: str | None = OutputField(example_values=["text/html"], alias="CONTENT-TYPE")
    date: str | None = OutputField(example_values=["Thu, 26 Jun 2014 18:54:30 GMT"], alias="DATE")
    etag: str | None = OutputField(example_values=['"92a46a-391c-4fbcb0eb2109d"'], alias="ETAG")
    keep_alive: str | None = OutputField(example_values=["timeout=15, max=80"], alias="KEEP-ALIVE")
    last_modified: str | None = OutputField(example_values=["Sat, 14 Jun 2014 12:37:30 GMT"], alias="LAST-MODIFIED")
    server: str | None = OutputField(example_values=["Apache"], alias="SERVER")
    vary: str | None = OutputField(example_values=["Accept-Encoding"], alias="VARY")


class URLRecordResultUrlworker(VendorSection):
    filemagic: str | None = OutputField(example_values=["HTML document text"])
    filetype: str | None = OutputField(example_values=["text/html"])
    has_file_analysis: bool | None = None
    http_code: int | None = OutputField(example_values=[200])
    http_response: HttpResponse | None = None
    ip: str | None = None
    md5: str | None = OutputField(example_values=["04072e86378dba3d8bbf772126164f85"])
    sha256: str | None = OutputField(example_values=["0bab81c82264a65205bf1a718c4d2511d698b365df44463294eec7859e4ba812"])
    url: str | None = OutputField(example_values=["http://www.test.com/sport/4x4_test/slides/IMG_0068.html"])


class UrlReputationURLRecordResult(VendorSection):
    safebrowsing: Safebrowsing | None = None
    urlworker: URLRecordResultUrlworker | None = None


class UrlReputationURLRecord(VendorSection):
    checked: int | None = OutputField(example_values=[1])
    date: str | None = OutputField(example_values=["2014-06-26T20:54:37.829000"])
    deep_analysis: bool | None = None
    httpcode: int | None = OutputField(example_values=[200])
    result: UrlReputationURLRecordResult | None = None
    secs: int | None = OutputField(example_values=[1403816077])
    url: str | None = OutputField(example_values=["http://www.test.com/sport/4x4_test/slides/IMG_0068.html"])


class GetPulsesPulseAuthor(VendorSection):
    avatar_url: str | None = OutputField(example_values=["/otxapi/users/avatar_image/media/avatars/user_2/resized/80/avatar_facdad1cb8.png"])
    id: str | None = OutputField(example_values=["2"])
    is_following: bool | None = None
    is_subscribed: bool | None = None
    username: str | None = OutputField(example_values=["testuser"], cef_types=["user name"])


class GetPulsesGroups(VendorSection):
    id: int | None = OutputField(example_values=[65])
    name: str | None = OutputField(example_values=["Linux malware"])


class Indicators(VendorSection):
    content: str | None = None
    created: str | None = OutputField(example_values=["2020-08-12T13:07:44"])
    description: str | None = None
    expiration: str | None = OutputField(example_values=["2021-10-01T00:00:00"])
    id: int | None = OutputField(example_values=[2319651173], column_name="Indicator ID")
    indicator: str | None = OutputField(example_values=["8.8.8.8"], column_name="Indicator Value")
    is_active: int | None = OutputField(example_values=[1])
    title: str | None = OutputField(example_values=["Command and Control"])
    type: str | None = OutputField(example_values=["IPv4"], column_name="Indicator Type")
