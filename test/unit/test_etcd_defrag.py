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

import re
import unittest
from test.unit import utils as test_utils
from typing import Optional

from kubemarine import demo
from kubemarine.core import errors, flow, static
from kubemarine.procedures import etcd_defrag

NOSPACE_ALARM = "memberID:8211f1d0f64f3269 alarm:NOSPACE\n"


class EtcdDefragTest(unittest.TestCase):
    def setUp(self):
        self.inventory = demo.generate_inventory(**demo.MINIHA)
        self.context = demo.create_silent_context(['fake.yaml'], procedure='etcd_defrag')
        self.procedure_inventory = {}
        self.control_plane = next(node for node in self.inventory['nodes'] if 'control-plane' in node['roles'])
        self.resources: Optional[demo.FakeResources] = None

    def _version(self) -> str:
        k8s_version = self.resources.cluster().inventory['services']['kubeadm']['kubernetesVersion']
        return static.GLOBALS['compatibility_map']['software']['etcd-defrag'][k8s_version]['version']

    def _new_resources(self) -> demo.FakeResources:
        self.resources = test_utils.FakeResources(self.context, self.inventory,
                                                  procedure_inventory=self.procedure_inventory,
                                                  nodes_context=demo.generate_nodes_context(self.inventory))
        return self.resources

    @staticmethod
    def _command(image: str, *, quota: int = 2147483648, compaction: str = 'true', auto_disalarm: str = 'true',
                 timeout: str = '90s', dry_run: bool = False) -> str:
        command = (f"env ETCD_DEFRAG_IMAGE={image} etcdctl etcd-defrag --cluster"
                   f" --etcd-storage-quota-bytes={quota} --compaction={compaction}"
                   f" --auto-disalarm={auto_disalarm} --command-timeout={timeout}")
        if dry_run:
            command += " --dry-run"
        return command

    def _add_defrag(self, command: str, *, stdout: str = 'Defragmenting endpoint ... OK\n', code: int = 0):
        results = demo.create_hosts_result([self.control_plane['address']], stdout=stdout, code=code)
        self.resources.fake_shell.add(results, 'sudo', [command])

    def _add_alarm_list(self, stdout: str = ''):
        results = demo.create_hosts_result([self.control_plane['address']], stdout=stdout)
        self.resources.fake_shell.add(results, 'sudo', ['etcdctl alarm list'])

    def _run(self):
        flow.run_actions(self.resources, [etcd_defrag.EtcdDefragAction()])

    def _called(self, command: str) -> int:
        return self.resources.fake_shell.called_times(self.control_plane['address'], 'sudo', [command])

    def _default_command(self, **kwargs) -> str:
        return self._command(f"ghcr.io/ahrtr/etcd-defrag:{self._version()}", **kwargs)

    def test_default_command_line(self):
        self._new_resources()
        command = self._default_command()
        self._add_defrag(command)
        self._add_alarm_list()
        self._run()
        self.assertEqual(1, self._called(command), "etcd-defrag was not run")
        self.assertEqual(1, self._called('etcdctl alarm list'), "Alarms were not checked")

    def test_dry_run(self):
        self.procedure_inventory['dry_run'] = True
        self._new_resources()
        command = self._default_command(dry_run=True)
        self._add_defrag(command)
        self._run()
        self.assertEqual(1, self._called(command), "etcd-defrag was not run")
        self.assertEqual(0, self._called('etcdctl alarm list'), "Alarms should not be checked in dry run")

    def test_overridden_parameters(self):
        self.procedure_inventory.update({
            'command_timeout': '5m', 'compaction': False, 'auto_disalarm': False,
        })
        self.inventory['plugin_defaults'] = {'installation': {'registry': 'private.registry'}}
        self.inventory['services'] = {'kubeadm': {'etcd': {'local': {'extraArgs': [
            {'name': 'quota-backend-bytes', 'value': '8589934592'}
        ]}}}}
        self._new_resources()
        command = self._command(f"private.registry/ahrtr/etcd-defrag:{self._version()}",
                                quota=8589934592, compaction='false', auto_disalarm='false', timeout='5m')
        self._add_defrag(command)
        self._add_alarm_list()
        self._run()
        self.assertEqual(1, self._called(command), "etcd-defrag was not run")

    def test_plugin_installed_explicit_settings(self):
        self.inventory['plugins'] = {'etcd-defrag': {
            'install': True, 'image': 'custom/etcd-defrag:v1', 'storageQuotaBytes': 4294967296,
            'installation': {'registry': 'plugin.registry'},
        }}
        self._new_resources()
        command = self._command("plugin.registry/custom/etcd-defrag:v1", quota=4294967296)
        self._add_defrag(command)
        self._add_alarm_list()
        self._run()
        self.assertEqual(1, self._called(command), "etcd-defrag was not run")

    def test_plugin_not_installed(self):
        self.inventory['plugins'] = {'etcd-defrag': {'install': False}}
        self._new_resources()
        command = self._default_command()
        self._add_defrag(command)
        self._add_alarm_list()
        self._run()
        self.assertEqual(1, self._called(command), "etcd-defrag was not run")

    def test_tool_failed(self):
        self._new_resources()
        command = self._default_command()
        self._add_defrag(command, stdout='context deadline exceeded\n', code=1)
        with self.assertRaisesRegex(Exception, re.escape(etcd_defrag.ERROR_DEFRAG_FAILED.format(code=1))), \
                test_utils.unwrap_fail():
            self._run()
        self.assertEqual(0, self._called('etcdctl alarm list'), "Alarms should not be checked after failure")

    def test_alarm_remains_auto_disalarm_failed(self):
        self._new_resources()
        command = self._default_command()
        self._add_defrag(command, stdout='Auto-disalarm failed: etcdserver: request timed out\n')
        self._add_alarm_list(NOSPACE_ALARM)
        with self.assertRaisesRegex(Exception, re.escape(etcd_defrag.ERROR_NOSPACE_ALARM_REMAINS)), \
                test_utils.unwrap_fail():
            self._run()

    def test_alarm_remains_auto_disalarm_disabled(self):
        self.procedure_inventory['auto_disalarm'] = False
        self._new_resources()
        command = self._default_command(auto_disalarm='false')
        self._add_defrag(command)
        self._add_alarm_list(NOSPACE_ALARM)
        with self.assertLogs(self.resources.logger(), level='WARNING') as logs:
            self._run()
        self.assertTrue(any(etcd_defrag.WARN_NOSPACE_ALARM_REMAINS in line for line in logs.output),
                        "Warning about active alarm was not logged")

    def test_inventory_not_changed(self):
        self._new_resources()
        self._add_defrag(self._default_command())
        self._add_alarm_list()
        self._run()
        self.assertEqual(self.inventory, self.resources.inventory(), "Inventory should not be changed")

    def test_unknown_procedure_key(self):
        self.procedure_inventory['unknown'] = True
        self._new_resources()
        with self.assertRaisesRegex(errors.FailException, r"'unknown' was unexpected"):
            self._run()
        history = self.resources.fake_shell.history.get(self.control_plane['address'], [])
        self.assertFalse(any('etcd-defrag' in str(item) for item in history), "etcd-defrag should not be run")

    def test_task_tree(self):
        self.assertEqual(['defrag'], list(etcd_defrag.tasks))


if __name__ == '__main__':
    unittest.main()
