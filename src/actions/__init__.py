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


from collections.abc import Callable
from functools import wraps
from typing import Concatenate

from soar_sdk.action_results import ActionResult
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Params


def preserve_failure_parameters[Input: Params, **Args, Output](
    action: Callable[Concatenate[Input, Args], Output],
) -> Callable[Concatenate[Input, Args], Output | ActionResult]:
    """Keep lookup inputs in expected failures while the SDK models successful results."""

    @wraps(action)
    def run(params: Input, *args: Args.args, **kwargs: Args.kwargs) -> Output | ActionResult:
        try:
            return action(params, *args, **kwargs)
        except ActionFailure as exc:
            return ActionResult(status=False, message=exc.message, param=params.model_dump(by_alias=True))

    return run
