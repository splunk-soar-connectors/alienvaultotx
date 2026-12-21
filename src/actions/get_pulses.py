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

import re

from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput, OutputField
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..otx import Asset, get_object
from ..outputs import GetPulsesOutput
from . import preserve_failure_parameters


class GetPulsesParams(Params):
    pulse_id: str = Param(description="Pulse ID to query", primary=True, cef_types=["otx pulse id"])


class PulseSummary(ActionOutput):
    num_indicators: int = OutputField(example_values=[9])


@preserve_failure_parameters
def get_pulses(params: GetPulsesParams, asset: Asset, soar: SOARClient[PulseSummary]) -> list[GetPulsesOutput]:
    if not re.fullmatch(r"[0-9a-fA-F]{24}", params.pulse_id):
        raise ActionFailure("Invalid pulse_id: expected a 24-character hexadecimal identifier")
    response = get_object(asset, f"/api/v1/pulses/{params.pulse_id}", missing_pulse_ok=True)
    if response is None:
        soar.set_message("No pulse found")
        return []
    indicators = response.get("indicators")
    soar.set_summary(PulseSummary(num_indicators=len(indicators) if isinstance(indicators, list) else 0))
    return [GetPulsesOutput(**response)]
