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


class Results(VendorSection):
    file_class: str | None = OutputField(example_values=["PEXE"])
    file_type: str | None = OutputField(example_values=["PE32 executable (GUI) Intel 80386 Mono/.Net assembly, for MS Windows"])
    filesize: str | None = OutputField(example_values=["437760"])
    md5: str | None = OutputField(example_values=["2eb14920c75d5e73264f77cfa273ad2c"])
    sha1: str | None = OutputField(example_values=["6c5360d41bd2b14b1565f5b18e5c203cf512e493"])
    sha256: str | None = OutputField(example_values=["4cf9322c49adebf63311a599dc225bbcbf16a253eca59bbe1a02e4ae1d824412"])
    ssdeep: str | None = None


class Info(VendorSection):
    results: Results | None = None


class Metadata(VendorSection):
    tlp: str | None = OutputField(example_values=["WHITE"])


class Adobemalwareclassifier(VendorSection):
    process_time: str | None = OutputField(example_values=["0.09975194931030273"])


class Avg(VendorSection):
    process_time: str | None = OutputField(example_values=["13.351222038269043"])


class Clamav(VendorSection):
    process_time: str | None = OutputField(example_values=["0.10851287841796875"])


class Dropped(VendorSection):
    clamav: str | None = None
    crc32: str | None = OutputField(example_values=["758B141B"])
    data: str | None = OutputField(
        example_values=[
            ':36086203\r\nif not exist %1 goto 4258881092\r\ncmd /C "%1 %2"\r\nif errorlevel 1 goto 36086203\r\n:4258881092\r\ndel %0'
        ]
    )
    md5: str | None = OutputField(example_values=["5a7f41b80fec5ad5fba2e36b07a5199d"])
    name: str | None = OutputField(example_values=["50BB.bat"])
    path: str | None = OutputField(example_values=["/home/cuckoo/cuckoo/storage/analyses/243284/files/7110490844/50BB.bat"])
    sha1: str | None = OutputField(example_values=["9d41cf52f6a128405da433944add6031c5fb2626"])
    sha256: str | None = OutputField(example_values=["5fd45d7b99653bf71bdc604983832c42ae650b7e7920d02375cf6576642285aa"])
    sha512: str | None = OutputField(
        example_values=[
            "39d94e853f66b46b41d08d14062a6024a647c2d0c9c64ba3ca9e2d1c2fb139934c5d49a41d6693c232b853266a0e72aef81c76b56c1b82451ad6054de9543021"  # pragma: allowlist secret
        ]
    )
    size: str | None = OutputField(example_values=["110"])
    ssdeep: str | None = OutputField(example_values=["3:0x8yMZLK6OWRNfeW3mngU64vHXMJATkUEMx8y56In:c8yGlRjUvvHXMJ2dn8y5Nn"])
    type: str | None = OutputField(example_values=["ASCII text, with CRLF line terminators"])


class ResultInfo(VendorSection):
    combined_score: int | None = OutputField(example_values=[0])


class Answers(VendorSection):
    data: str | None = OutputField(example_values=["23.102.23.44"])
    type: str | None = OutputField(example_values=["A"])


class DNSRecord(VendorSection):
    answers: list[Answers] | None = None
    request: str | None = OutputField(example_values=["time.windows.com"])
    type: str | None = OutputField(example_values=["A"])


class Hosts(VendorSection):
    country_name: str | None = OutputField(example_values=["unknown"])
    hostname: str | None = None
    inaddrarpa: str | None = None
    ip: str | None = OutputField(example_values=["8.8.8.8"])


class Udp(VendorSection):
    dport: str | None = OutputField(example_values=["137"])
    dst: str | None = OutputField(example_values=["192.168.56.255"])
    offset: str | None = OutputField(example_values=["1590"])
    sport: str | None = OutputField(example_values=["137"])
    src: str | None = OutputField(example_values=["192.168.56.105"])
    time: str | None = OutputField(example_values=["3.1906330585479736"])


class SandboxNetwork(VendorSection):
    dns: list[DNSRecord] | None = None
    hosts: list[Hosts] | None = None
    pcap_sha256: str | None = OutputField(example_values=["f289b02df975f9dec9b5d113de60122a65a70db8a4ad89977f3b31230557d4bc"])
    sorted_pcap_sha256: str | None = OutputField(example_values=["e636a264a260efcf9eef52b32e8ce82600379faa817ce68387aae533a412ea3b"])
    udp: list[Udp] | None = None


class SignaturesIndicatorDetail(VendorSection):
    avast: str | None = OutputField(example_values=["Win32:Malware-gen"], alias="Avast")
    baidu: str | None = OutputField(example_values=["Win32.Trojan.WisdomEyes.151026.9950.9995"], alias="Baidu")
    eset_nod32: str | None = OutputField(example_values=["a variant of MSIL/Injector.OWA"], alias="ESET-NOD32")
    gdata: str | None = OutputField(example_values=["MSIL.Trojan.Injector.HA"], alias="GData")
    k7gw: str | None = OutputField(example_values=["Trojan ( 004e2d4b1 )"], alias="K7GW")
    kaspersky: str | None = OutputField(example_values=["UDS:DangerousObject.Multi.Generic"], alias="Kaspersky")
    mcafee: str | None = OutputField(example_values=["RDN/Generic PWS.bfr"], alias="McAfee")
    mcafee_gw_edition: str | None = OutputField(example_values=["BehavesLike.Win32.Backdoor.gh"], alias="McAfee-GW-Edition")
    process: str | None = OutputField(
        example_values=["e80463bc-023b-11e6-8a75-001e67afb360.exe -> C:\\Users\\mike\\AppData\\Local\\Temp\\4376\\50BB.bat"], alias="Process"
    )
    qihoo_360: str | None = OutputField(example_values=["HEUR/QVM03.0.Malware.Gen"], alias="Qihoo-360")
    rising: str | None = OutputField(example_values=["PE:Malware.Generic/QRS!1.9E2D [F]"], alias="Rising")
    binary: str | None = OutputField(example_values=["C:\\Users\\mike\\AppData\\Roaming\\ACCTgLib\\atlleui.exe"])
    copy_: str | None = OutputField(example_values=["C:\\Users\\mike\\AppData\\Roaming\\ACCTgLib\\atlleui.exe"], alias="copy")
    data: str | None = OutputField(example_values=["C:\\Users\\mike\\AppData\\Roaming\\ACCTgLib\\atlleui.exe"])
    key: str | None = OutputField(example_values=["HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\bcdpcapi"])
    section: str | None = OutputField(
        example_values=[
            "name: .text, entropy: 7.97, characteristics: IMAGE_SCN_CNT_CODE|IMAGE_SCN_MEM_EXECUTE|IMAGE_SCN_MEM_READ, raw_size: 0x00041800, virtual_size: 0x000417f4"
        ]
    )
    self_read: str | None = OutputField(
        example_values=["process: e80463bc-023b-11e6-8a75-001e67afb360.exe, pid: 3628, offset: 0x00000000, length: 0x0006ae00"]
    )


class Signatures(VendorSection):
    alert: bool | None = None
    confidence: str | None = OutputField(example_values=["50"])
    data: list[SignaturesIndicatorDetail] | None = None
    description: str | None = OutputField(example_values=["Creates RWX memory"])
    name: str | None = OutputField(example_values=["injection_rwx"])
    severity: str | None = OutputField(example_values=["2"])
    weight: str | None = OutputField(example_values=["1"])


class VirustotalResults(VendorSection):
    sig: str | None = None
    vendor: str | None = OutputField(example_values=["Bkav"])


class Alyac(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["1.0.1.9"])


class VirusTotalScansAvg(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["16.0.0.4545"])


class Avware(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["1.5.0.42"])


class AdAware(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["3.0.2.1015"])


class Aegislab(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["4.2"])


class AhnlabV3(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["2016.04.15.00"])


class Alibaba(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["1.0"])


class AntiyAvl(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["1.0.0.1"])


class Arcabit(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["1.0.0.669"])


class Avast(VendorSection):
    detected: bool | None = None
    result: str | None = OutputField(example_values=["Win32:Malware-gen"])
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["8.0.1489.320"])


class Avira(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["8.3.3.4"])


class BaiduInternational(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["3.5.1.41473"])


class Baidu(VendorSection):
    detected: bool | None = None
    result: str | None = OutputField(example_values=["Win32.Trojan.WisdomEyes.151026.9950.9995"])
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["1.0.0.2"])


class Bitdefender(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["7.2"])


class Bkav(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["1.3.0.7744"])


class CatQuickheal(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["14.00"])


class Cmc(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160412"])
    version: str | None = OutputField(example_values=["1.1.0.977"])


class VirusTotalScansClamav(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["0.98.5.0"])


class Comodo(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["24802"])


class Cyren(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["5.4.16.7"])


class Drweb(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["7.0.18.3140"])


class EsetNod32(VendorSection):
    detected: bool | None = None
    result: str | None = OutputField(example_values=["a variant of MSIL/Injector.OWA"])
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["13335"])


class Emsisoft(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["3.5.0.656"])


class FProt(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["4.7.1.166"])


class FSecure(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["11.0.19100.45"])


class Fortinet(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160413"])
    version: str | None = OutputField(example_values=["5.1.220.0"])


class Gdata(VendorSection):
    detected: bool | None = None
    result: str | None = OutputField(example_values=["MSIL.Trojan.Injector.HA"])
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["25"])


class Ikarus(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["T3.2.0.9.0"])


class Jiangmin(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["16.0.100"])


class K7antivirus(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["9.221.19308"])


class K7gw(VendorSection):
    detected: bool | None = None
    result: str | None = OutputField(example_values=["Trojan ( 004e2d4b1 )"])
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["9.221.19308"])


class Kaspersky(VendorSection):
    detected: bool | None = None
    result: str | None = OutputField(example_values=["UDS:DangerousObject.Multi.Generic"])
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["15.0.1.13"])


class Kingsoft(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["2013.8.14.323"])


class Malwarebytes(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["2.1.1.1115"])


class McafeeGwEdition(VendorSection):
    detected: bool | None = None
    result: str | None = OutputField(example_values=["BehavesLike.Win32.Backdoor.gh"])
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["v2015"])


class Mcafee(VendorSection):
    detected: bool | None = None
    result: str | None = OutputField(example_values=["RDN/Generic PWS.bfr"])
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["6.0.6.653"])


class MicroworldEscan(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["12.0.250.0"])


class Microsoft(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["1.1.12603.0"])


class NanoAntivirus(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["1.0.30.7834"])


class Panda(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["4.6.4.2"])


class Qihoo360(VendorSection):
    detected: bool | None = None
    result: str | None = OutputField(example_values=["HEUR/QVM03.0.Malware.Gen"])
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["1.0.0.1120"])


class Rising(VendorSection):
    detected: bool | None = None
    result: str | None = OutputField(example_values=["PE:Malware.Generic/QRS!1.9E2D [F]"])
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["25.0.0.18"])


class Superantispyware(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["5.6.0.1032"])


class Sophos(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["4.98.0"])


class Symantec(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["20151.1.0.32"])


class Thehacker(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160412"])
    version: str | None = OutputField(example_values=["6.8.0.5.892"])


class Totaldefense(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["37.1.62.1"])


class TrendmicroHousecall(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["9.800.0.1009"])


class Trendmicro(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["9.740.0.1012"])


class Vba32(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["3.12.26.4"])


class Vipre(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["48618"])


class Virobot(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["2014.3.20.0"])


class Yandex(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160412"])
    version: str | None = OutputField(example_values=["5.5.1.3"])


class Zillya(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["2.0.0.2783"])


class Nprotect(VendorSection):
    detected: bool | None = None
    result: str | None = None
    update: str | None = OutputField(example_values=["20160414"])
    version: str | None = OutputField(example_values=["2016-04-14.01"])


class VirusTotalScans(VendorSection):
    alyac: Alyac | None = OutputField(alias="ALYac")
    avg: VirusTotalScansAvg | None = OutputField(alias="AVG")
    avware: Avware | None = OutputField(alias="AVware")
    ad_aware: AdAware | None = OutputField(alias="Ad-Aware")
    aegislab: Aegislab | None = OutputField(alias="AegisLab")
    ahnlab_v3: AhnlabV3 | None = OutputField(alias="AhnLab-V3")
    alibaba: Alibaba | None = OutputField(alias="Alibaba")
    antiy_avl: AntiyAvl | None = OutputField(alias="Antiy-AVL")
    arcabit: Arcabit | None = OutputField(alias="Arcabit")
    avast: Avast | None = OutputField(alias="Avast")
    avira: Avira | None = OutputField(alias="Avira")
    baidu_international: BaiduInternational | None = OutputField(alias="Baidu-International")
    baidu: Baidu | None = OutputField(alias="Baidu")
    bitdefender: Bitdefender | None = OutputField(alias="BitDefender")
    bkav: Bkav | None = OutputField(alias="Bkav")
    cat_quickheal: CatQuickheal | None = OutputField(alias="CAT-QuickHeal")
    cmc: Cmc | None = OutputField(alias="CMC")
    clamav: VirusTotalScansClamav | None = OutputField(alias="ClamAV")
    comodo: Comodo | None = OutputField(alias="Comodo")
    cyren: Cyren | None = OutputField(alias="Cyren")
    drweb: Drweb | None = OutputField(alias="DrWeb")
    eset_nod32: EsetNod32 | None = OutputField(alias="ESET-NOD32")
    emsisoft: Emsisoft | None = OutputField(alias="Emsisoft")
    f_prot: FProt | None = OutputField(alias="F-Prot")
    f_secure: FSecure | None = OutputField(alias="F-Secure")
    fortinet: Fortinet | None = OutputField(alias="Fortinet")
    gdata: Gdata | None = OutputField(alias="GData")
    ikarus: Ikarus | None = OutputField(alias="Ikarus")
    jiangmin: Jiangmin | None = OutputField(alias="Jiangmin")
    k7antivirus: K7antivirus | None = OutputField(alias="K7AntiVirus")
    k7gw: K7gw | None = OutputField(alias="K7GW")
    kaspersky: Kaspersky | None = OutputField(alias="Kaspersky")
    kingsoft: Kingsoft | None = OutputField(alias="Kingsoft")
    malwarebytes: Malwarebytes | None = OutputField(alias="Malwarebytes")
    mcafee_gw_edition: McafeeGwEdition | None = OutputField(alias="McAfee-GW-Edition")
    mcafee: Mcafee | None = OutputField(alias="McAfee")
    microworld_escan: MicroworldEscan | None = OutputField(alias="MicroWorld-eScan")
    microsoft: Microsoft | None = OutputField(alias="Microsoft")
    nano_antivirus: NanoAntivirus | None = OutputField(alias="NANO-Antivirus")
    panda: Panda | None = OutputField(alias="Panda")
    qihoo_360: Qihoo360 | None = OutputField(alias="Qihoo-360")
    rising: Rising | None = OutputField(alias="Rising")
    superantispyware: Superantispyware | None = OutputField(alias="SUPERAntiSpyware")
    sophos: Sophos | None = OutputField(alias="Sophos")
    symantec: Symantec | None = OutputField(alias="Symantec")
    tencent: AntiyAvl | None = OutputField(alias="Tencent")
    thehacker: Thehacker | None = OutputField(alias="TheHacker")
    totaldefense: Totaldefense | None = OutputField(alias="TotalDefense")
    trendmicro_housecall: TrendmicroHousecall | None = OutputField(alias="TrendMicro-HouseCall")
    trendmicro: Trendmicro | None = OutputField(alias="TrendMicro")
    vba32: Vba32 | None = OutputField(alias="VBA32")
    vipre: Vipre | None = OutputField(alias="VIPRE")
    virobot: Virobot | None = OutputField(alias="ViRobot")
    yandex: Yandex | None = OutputField(alias="Yandex")
    zillya: Zillya | None = OutputField(alias="Zillya")
    zoner: Alibaba | None = OutputField(alias="Zoner")
    nprotect: Nprotect | None = OutputField(alias="nProtect")


class Virustotal(VendorSection):
    md5: str | None = OutputField(example_values=["2eb14920c75d5e73264f77cfa273ad2c"])
    permalink: str | None = OutputField(
        example_values=["https://www.virustotal.com/file/4cf9322c49adebf63311a599dc225bbcbf16a253eca59bbe1a02e4ae1d824412/analysis/1460650430/"]
    )
    positives: str | None = OutputField(example_values=["10"])
    resource: str | None = OutputField(example_values=["2eb14920c75d5e73264f77cfa273ad2c"])
    response_code: str | None = OutputField(example_values=["1"])
    results: list[VirustotalResults] | None = None
    scan_date: str | None = OutputField(example_values=["2016-04-14 16:13:50"])
    scan_id: str | None = OutputField(example_values=["4cf9322c49adebf63311a599dc225bbcbf16a253eca59bbe1a02e4ae1d824412-1460650430"])
    scans: VirusTotalScans | None = None
    sha1: str | None = OutputField(example_values=["6c5360d41bd2b14b1565f5b18e5c203cf512e493"])
    sha256: str | None = OutputField(example_values=["4cf9322c49adebf63311a599dc225bbcbf16a253eca59bbe1a02e4ae1d824412"])
    total: str | None = OutputField(example_values=["57"])
    verbose_msg: str | None = OutputField(example_values=["Scan finished, information embedded"])


class CuckooResult(VendorSection):
    dropped: list[Dropped] | None = None
    hostname: str | None = OutputField(example_values=["cuckoo1"])
    info: ResultInfo | None = None
    network: SandboxNetwork | None = None
    sha256: str | None = OutputField(example_values=["4cf9322c49adebf63311a599dc225bbcbf16a253eca59bbe1a02e4ae1d824412"])
    signatures: list[Signatures] | None = None
    virustotal: Virustotal | None = None


class Cuckoo(VendorSection):
    result: CuckooResult | None = None


class DisaEntrypointResults(VendorSection):
    error_disa: str | None = None


class DisaEntrypoint(VendorSection):
    process_time: str | None = OutputField(example_values=["0.013176918029785156"])
    results: DisaEntrypointResults | None = None


class ExiftoolResults(VendorSection):
    character_set: str | None = OutputField(example_values=["Unicode"], alias="Character_Set")
    code_size: str | None = OutputField(example_values=["268288"], alias="Code_Size")
    company_name: str | None = OutputField(example_values=["Sysinternals - www.sysinternals.com"], alias="Company_Name")
    entry_point: str | None = OutputField(example_values=["0x437ee"], alias="Entry_Point")
    file_description: str | None = OutputField(example_values=["Autostart program viewer"], alias="File_Description")
    file_flags: str | None = OutputField(example_values=["(none)"], alias="File_Flags")
    file_flags_mask: str | None = OutputField(example_values=["0x003f"], alias="File_Flags_Mask")
    file_inode_change_date_time: str | None = OutputField(example_values=["2016:04:14 12:24:43+00:00"], alias="File_Inode_Change_Date/Time")
    file_os: str | None = OutputField(example_values=["Windows NT 32-bit"], alias="File_OS")
    file_subtype: str | None = OutputField(example_values=["0"], alias="File_Subtype")
    file_version: str | None = OutputField(example_values=["12.02"], alias="File_Version")
    file_version_number: str | None = OutputField(example_values=["12.2.0.0"], alias="File_Version_Number")
    image_version: str | None = OutputField(example_values=["0.0"], alias="Image_Version")
    initialized_data_size: str | None = OutputField(example_values=["168448"], alias="Initialized_Data_Size")
    internal_name: str | None = OutputField(example_values=["Sysinternals Autoruns"], alias="Internal_Name")
    language_code: str | None = OutputField(example_values=["English (U.S.)"], alias="Language_Code")
    legal_copyright: str | None = OutputField(example_values=["Copyright (C) 2002-2014 Mark Russinovich"], alias="Legal_Copyright")
    linker_version: str | None = OutputField(example_values=["6.0"], alias="Linker_Version")
    mime_type: str | None = OutputField(example_values=["application/octet-stream"], alias="MIME_Type")
    machine_type: str | None = OutputField(example_values=["Intel 386 or later, and compatibles"], alias="Machine_Type")
    os_version: str | None = OutputField(example_values=["4.0"], alias="OS_Version")
    object_file_type: str | None = OutputField(example_values=["Executable application"], alias="Object_File_Type")
    original_filename: str | None = OutputField(example_values=["autoruns.exe"], alias="Original_Filename")
    pe_type: str | None = OutputField(example_values=["PE32"], alias="PE_Type")
    product_name: str | None = OutputField(example_values=["Sysinternals autoruns"], alias="Product_Name")
    product_version: str | None = OutputField(example_values=["12.02"], alias="Product_Version")
    product_version_number: str | None = OutputField(example_values=["12.2.0.0"], alias="Product_Version_Number")
    subsystem: str | None = OutputField(example_values=["Windows GUI"], alias="Subsystem")
    subsystem_version: str | None = OutputField(example_values=["4.0"], alias="Subsystem_Version")
    time_stamp: str | None = OutputField(example_values=["2016:04:14 09:19:11+00:00"], alias="Time_Stamp")
    uninitialized_data_size: str | None = OutputField(example_values=["0"], alias="Uninitialized_Data_Size")


class Exiftool(VendorSection):
    process_time: str | None = OutputField(example_values=["0.27605199813842773"])
    results: ExiftoolResults | None = None


class Imports(VendorSection):
    address: str | None = OutputField(example_values=["0x402000"])
    dll: str | None = OutputField(example_values=["mscoree.dll"])
    name: str | None = OutputField(example_values=["_CorExeMain"])


class Sections(VendorSection):
    misc_virtualsize: str | None = OutputField(example_values=["268276"], alias="Misc_VirtualSize")
    name: str | None = OutputField(example_values=[".text"], alias="Name")
    sizeofrawdata: str | None = OutputField(example_values=["268288"], alias="SizeOfRawData")
    virtualaddress: str | None = OutputField(example_values=["8192"], alias="VirtualAddress")
    entropy: str | None = OutputField(example_values=["7.97"])


class VersionInformation(VendorSection):
    name: str | None = OutputField(example_values=["LegalCopyright"])
    value: str | None = OutputField(example_values=["Copyright (C) 2002-2014 Mark Russinovich"])


class Pe32infoResults(VendorSection):
    imphash: str | None = OutputField(example_values=["f34d5f2d4577ed6d9ceec516c1f5a744"])
    imports: list[Imports] | None = None
    pehash: str | None = OutputField(example_values=["ca2984cdec06b9817d780862177fbfd5b9dba70e"])
    richhash: str | None = None
    sections: list[Sections] | None = None
    signed: str | None = OutputField(example_values=["0"])
    version_information: list[VersionInformation] | None = None


class Pe32info(VendorSection):
    process_time: str | None = OutputField(example_values=["1.9886260032653809"])
    results: Pe32infoResults | None = None


class Detection(VendorSection):
    name: str | None = OutputField(example_values=["entropy_based"])
    value: str | None = OutputField(example_values=["1"])


class PeanomalResults(VendorSection):
    anomalies: str | None = OutputField(example_values=["3"])
    detection: list[Detection] | None = None


class Peanomal(VendorSection):
    process_time: str | None = OutputField(example_values=["0.14400315284729004"])
    results: PeanomalResults | None = None


class Yarad(VendorSection):
    process_time: str | None = OutputField(example_values=["0.01549386978149414"])


class Plugins(VendorSection):
    adobemalwareclassifier: Adobemalwareclassifier | None = None
    avg: Avg | None = None
    clamav: Clamav | None = None
    cuckoo: Cuckoo | None = None
    disa_entrypoint: DisaEntrypoint | None = None
    exiftool: Exiftool | None = None
    pe32info: Pe32info | None = None
    peanomal: Peanomal | None = None
    yarad: Yarad | None = None


class FileAnalysis(VendorSection):
    analysis_time: int | None = OutputField(example_values=[125743941])
    datetime_int: str | None = OutputField(example_values=["2016-04-14T12:24:43"])
    has_s3: bool | None = OutputField(alias="has_S3")
    hash: str | None = OutputField(example_values=["4cf9322c49adebf63311a599dc225bbcbf16a253eca59bbe1a02e4ae1d824412"])
    info: Info | None = None
    metadata: Metadata | None = None
    plugins: Plugins | None = None
