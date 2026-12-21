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

from typing import Any

from pydantic import ModelWrapValidatorHandler, model_validator
from soar_sdk.action_results import ActionOutput


class VendorSection(ActionOutput):
    @model_validator(mode="wrap")
    @classmethod
    def preserve_vendor_keys(cls, value: Any, handler: ModelWrapValidatorHandler) -> ActionOutput:
        if not isinstance(value, (dict, cls)):
            raise ValueError("Expected an OTX response object")
        # The SDK fills optional fields during validation. Keep those defaults out of the raw API response.
        return handler(value.copy() if isinstance(value, dict) else value)
