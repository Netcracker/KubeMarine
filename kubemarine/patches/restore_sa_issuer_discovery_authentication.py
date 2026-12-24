# Copyright 2021-2023 NetCracker Technology Corporation
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
from textwrap import dedent

from kubemarine import kubernetes_accounts
from kubemarine.core.action import Action
from kubemarine.core.patch import RegularPatch
from kubemarine.core.resources import DynamicResources


class TheAction(Action):
    def __init__(self) -> None:
        super().__init__("Restore service account issuer discovery authentication")

    def run(self, res: DynamicResources) -> None:
        kubernetes_accounts.handle_authenticated_sa_issuer_discovery(res.cluster())


class RestoreSAIssuerDiscoveryAuthentication(RegularPatch):
    def __init__(self) -> None:
        super().__init__("restore_sa_issuer_discovery_authentication")

    @property
    def action(self) -> Action:
        return TheAction()

    @property
    def description(self) -> str:
        return dedent(
            """\
            Apply the new default rbac.authenticated-issuer-discovery: true.
            The service account issuer discovery endpoints will require authentication, as in default Kubernetes.
            Unauthenticated access is removed by deleting the
            kubemarine-unauthenticated-service-account-issuer-discovery ClusterRoleBinding,
            unless rbac.authenticated-issuer-discovery: false is set in the inventory.
            To keep unauthenticated access, set rbac.authenticated-issuer-discovery: false before migration,
            or skip this patch.
            """.rstrip()
        )
