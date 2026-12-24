# Copyright 2021-2023 NetCracker Technology Corporation
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import unittest
from typing import Optional
from unittest import mock

import yaml

from kubemarine import demo, kubernetes_accounts
from kubemarine.core import utils

CRB_NAME = 'kubemarine-unauthenticated-service-account-issuer-discovery'
TMP_PATH = '/tmp/issuer-discovery-crb.yaml'
APPLY_CMD = f'kubectl apply -f {TMP_PATH}'
DELETE_CMD = f'kubectl delete --ignore-not-found -f {TMP_PATH}'


class SAIssuerDiscoveryTest(unittest.TestCase):
    def setUp(self):
        self.inventory = demo.generate_inventory(**demo.MINIHA)

    def _set_flag(self, value: Optional[bool]):
        if value is not None:
            self.inventory.setdefault('rbac', {})['authenticated-issuer-discovery'] = value

    def _run_handler(self, expected_cmd: str) -> demo.FakeKubernetesCluster:
        cluster = demo.new_cluster(self.inventory)
        first_control_plane = cluster.nodes['control-plane'].get_first_member()
        cluster.fake_shell.add(demo.create_nodegroup_result(first_control_plane, hide=False),
                               'sudo', [expected_cmd])

        with mock.patch.object(utils, utils.get_remote_tmp_path.__name__, return_value=TMP_PATH):
            kubernetes_accounts.handle_authenticated_sa_issuer_discovery(cluster)

        for host in cluster.nodes['control-plane'].get_hosts():
            self.assertEqual(host == first_control_plane.get_host(),
                             cluster.fake_shell.is_called(host, 'sudo', [expected_cmd]),
                             f"Unexpected execution of {expected_cmd!r} on {host}")

        return cluster

    def _assert_crb_manifest(self, cluster: demo.FakeKubernetesCluster):
        host = cluster.nodes['control-plane'].get_first_member().get_host()
        crb = yaml.safe_load(cluster.fake_fs.read(host, TMP_PATH))
        self.assertEqual('ClusterRoleBinding', crb['kind'])
        self.assertEqual(CRB_NAME, crb['metadata']['name'])
        self.assertEqual([{'apiGroup': 'rbac.authorization.k8s.io', 'kind': 'Group', 'name': 'system:unauthenticated'}],
                         crb['subjects'])
        self.assertEqual('ClusterRole', crb['roleRef']['kind'])
        self.assertEqual('system:service-account-issuer-discovery', crb['roleRef']['name'])

    def test_default_enriched_to_authenticated(self):
        cluster = demo.new_cluster(self.inventory)
        self.assertIs(True, cluster.inventory['rbac']['authenticated-issuer-discovery'])

    def test_explicit_value_preserved(self):
        for value in (True, False):
            with self.subTest(f"authenticated-issuer-discovery: {value}"):
                self.setUp()
                self._set_flag(value)
                cluster = demo.new_cluster(self.inventory)
                self.assertIs(value, cluster.inventory['rbac']['authenticated-issuer-discovery'])

    def test_default_deletes_crb(self):
        cluster = self._run_handler(DELETE_CMD)
        self._assert_crb_manifest(cluster)

    def test_explicit_authenticated_deletes_crb(self):
        self._set_flag(True)
        self._run_handler(DELETE_CMD)

    def test_explicit_unauthenticated_applies_crb(self):
        self._set_flag(False)
        cluster = self._run_handler(APPLY_CMD)
        self._assert_crb_manifest(cluster)


if __name__ == '__main__':
    unittest.main()
