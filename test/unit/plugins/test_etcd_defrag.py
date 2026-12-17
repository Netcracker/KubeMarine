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

import unittest
from typing import Optional

import yaml

from kubemarine import demo
from kubemarine.core import static, utils
from kubemarine.core import defaults
from kubemarine.plugins import etcd_defrag

EXAMPLE_RULE = "(dbSizeFree/dbSize*100 >= 45 && dbSize >= 100*1024*1024) " \
               "|| (dbQuotaUsage >= 0.7 && dbSizeFree/dbQuota*100 >= 10) " \
               "|| (dbQuotaUsage >= 0.9 && dbSizeFree/dbQuota*100 >= 5)"


def _expected_version(cluster: demo.FakeKubernetesCluster) -> str:
    k8s_version = cluster.inventory['services']['kubeadm']['kubernetesVersion']
    return static.GLOBALS['compatibility_map']['software']['etcd-defrag'][k8s_version]['version']


class _EtcdDefragTest(unittest.TestCase):
    def setUp(self):
        self.inventory = demo.generate_inventory(**demo.MINIHA)
        self.plugin = self.inventory.setdefault('plugins', {}).setdefault('etcd-defrag', {})

    def _new_cluster(self) -> demo.FakeKubernetesCluster:
        return demo.new_cluster(self.inventory)

    def _set_etcd_quota(self, value: str):
        self.inventory.setdefault('services', {}).setdefault('kubeadm', {}) \
            .setdefault('etcd', {}).setdefault('local', {})['extraArgs'] = [
                {'name': 'quota-backend-bytes', 'value': value}
            ]


class ResolutionTest(_EtcdDefragTest):
    def test_default_image(self):
        cluster = self._new_cluster()
        self.assertEqual(f"ghcr.io/ahrtr/etcd-defrag:{_expected_version(cluster)}",
                         etcd_defrag.get_image(cluster.inventory))

    def test_plugin_defaults_registry(self):
        self.inventory['plugin_defaults'] = {'installation': {'registry': 'defaults.registry'}}
        cluster = self._new_cluster()
        self.assertEqual(f"defaults.registry/ahrtr/etcd-defrag:{_expected_version(cluster)}",
                         etcd_defrag.get_image(cluster.inventory))

    def test_plugin_registry(self):
        self.inventory['plugin_defaults'] = {'installation': {'registry': 'defaults.registry'}}
        self.plugin['installation'] = {'registry': 'plugin.registry'}
        cluster = self._new_cluster()
        self.assertEqual(f"plugin.registry/ahrtr/etcd-defrag:{_expected_version(cluster)}",
                         etcd_defrag.get_image(cluster.inventory))

    def test_redefined_image(self):
        self.plugin['image'] = 'custom/etcd-defrag:v1'
        cluster = self._new_cluster()
        self.assertEqual("ghcr.io/custom/etcd-defrag:v1", etcd_defrag.get_image(cluster.inventory))

    def test_default_quota(self):
        cluster = self._new_cluster()
        self.assertEqual(2147483648, etcd_defrag.get_storage_quota_bytes(cluster.inventory))

    def test_quota_from_extra_args(self):
        self._set_etcd_quota('8589934592')
        cluster = self._new_cluster()
        self.assertEqual(8589934592, etcd_defrag.get_storage_quota_bytes(cluster.inventory))

    def test_explicit_quota_wins(self):
        self._set_etcd_quota('8589934592')
        self.plugin['storageQuotaBytes'] = 4294967296
        cluster = self._new_cluster()
        self.assertEqual(4294967296, etcd_defrag.get_storage_quota_bytes(cluster.inventory))


class TemplatesTest(_EtcdDefragTest):
    def _render_namespace(self, cluster: demo.FakeKubernetesCluster) -> dict:
        with utils.open_internal('templates/plugins/etcd-defrag-namespace.yaml.j2') as stream:
            template = stream.read()
        env = defaults.Environment(cluster.log, cluster.inventory)
        return yaml.safe_load(env.from_string(template).render())

    def _render_cronjob(self) -> dict:
        cronjob: dict = yaml.safe_load(etcd_defrag.render_cronjob(self._new_cluster()))
        return cronjob

    @staticmethod
    def _pod_spec(cronjob: dict) -> dict:
        pod_spec: dict = cronjob['spec']['jobTemplate']['spec']['template']['spec']
        return pod_spec

    @staticmethod
    def _expected_args(rule: Optional[str] = None, quota: int = 2147483648, timeout: str = '90s'):
        return [
            'etcd-defrag',
            '--cluster',
            '--endpoints=https://127.0.0.1:2379',
            '--cacert=/etc/kubernetes/pki/etcd/ca.crt',
            '--cert=/etc/kubernetes/pki/etcd/server.crt',
            '--key=/etc/kubernetes/pki/etcd/server.key',
            *([f'--defrag-rule={rule}'] if rule is not None else []),
            '--compaction=false',
            '--continue-on-error=false',
            '--move-leader',
            '--wait-between-defrags=10s',
            f'--etcd-storage-quota-bytes={quota}',
            f'--command-timeout={timeout}',
        ]

    def test_namespace(self):
        for namespace in (None, 'custom-namespace'):
            with self.subTest(namespace=namespace):
                if namespace:
                    self.plugin['namespace'] = namespace
                namespace_obj = self._render_namespace(self._new_cluster())
                self.assertEqual('Namespace', namespace_obj['kind'])
                self.assertEqual(namespace or 'etcd-defrag', namespace_obj['metadata']['name'])
                labels = namespace_obj['metadata']['labels']
                for mode in ('enforce', 'audit', 'warn'):
                    self.assertEqual('privileged', labels[f'pod-security.kubernetes.io/{mode}'])

    def test_cronjob_overrides(self):
        rule = EXAMPLE_RULE
        resources = {'requests': {'cpu': '10m', 'memory': '64Mi'}, 'limits': {'cpu': '1', 'memory': '256Mi'}}
        self.plugin.update({
            'namespace': 'custom-namespace',
            'image': 'custom/etcd-defrag:v1',
            'schedule': '0 * * * *',
            'timeZone': 'Asia/Tashkent',
            'defragRule': rule,
            'commandTimeout': '5m',
            'storageQuotaBytes': 8589934592,
            'jobsHistoryLimit': 24,
            'ttlSecondsAfterFinished': 86400,
            'resources': resources,
            'installation': {'registry': 'plugin.registry'},
        })
        cronjob = self._render_cronjob()
        self.assertEqual('custom-namespace', cronjob['metadata']['namespace'])
        spec = cronjob['spec']
        self.assertEqual('0 * * * *', spec['schedule'])
        self.assertEqual('Asia/Tashkent', spec['timeZone'])
        self.assertEqual(24, spec['successfulJobsHistoryLimit'])
        self.assertEqual(24, spec['failedJobsHistoryLimit'])
        self.assertEqual(86400, spec['jobTemplate']['spec']['ttlSecondsAfterFinished'])

        container = self._pod_spec(cronjob)['containers'][0]
        self.assertEqual('plugin.registry/custom/etcd-defrag:v1', container['image'])
        self.assertEqual(self._expected_args(rule=rule, quota=8589934592, timeout='5m'), container['args'])
        self.assertEqual(resources, container['resources'])

    def test_cronjob_quota_from_extra_args(self):
        self._set_etcd_quota('8589934592')
        container = self._pod_spec(self._render_cronjob())['containers'][0]
        self.assertIn('--etcd-storage-quota-bytes=8589934592', container['args'])


if __name__ == '__main__':
    unittest.main()
