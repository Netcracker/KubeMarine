#!/usr/bin/env python3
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

from collections import OrderedDict
from typing import List

from kubemarine.core import flow
from kubemarine.core.cluster import KubernetesCluster
from kubemarine.plugins import etcd_defrag

ERROR_DEFRAG_FAILED = "etcd-defrag failed with exit code {code}. See the output above for details."
ERROR_NOSPACE_ALARM_REMAINS = (
    "etcd NOSPACE alarm is still active after defragmentation. "
    "The space in use is probably real data: clean up unnecessary data or increase etcd 'quota-backend-bytes', "
    "and then disarm the alarm with 'etcdctl alarm disarm'."
)
WARN_NOSPACE_ALARM_REMAINS = (
    "etcd NOSPACE alarm is still active because 'auto_disalarm' is disabled. "
    "Run 'etcdctl alarm disarm' on a control-plane node to disarm it."
)


def _bool_flag(value: bool) -> str:
    return 'true' if value else 'false'


def get_defrag_command(cluster: KubernetesCluster) -> str:
    procedure = cluster.procedure_inventory
    inventory = cluster.inventory
    command = (
        f"env ETCD_DEFRAG_IMAGE={etcd_defrag.get_image(inventory)} etcdctl etcd-defrag --cluster"
        f" --etcd-storage-quota-bytes={etcd_defrag.get_storage_quota_bytes(inventory)}"
        f" --compaction={_bool_flag(procedure.get('compaction', True))}"
        f" --auto-disalarm={_bool_flag(procedure.get('auto_disalarm', True))}"
        f" --command-timeout={procedure.get('command_timeout', '90s')}"
    )
    if procedure.get('dry_run', False):
        command += " --dry-run"

    return command


def defrag(cluster: KubernetesCluster) -> None:
    log = cluster.log
    procedure = cluster.procedure_inventory
    node = cluster.nodes['control-plane'].get_online_nodes(True).get_first_member()
    log.debug(f"etcd will be defragmented using {node.get_node_name()}")

    result = node.sudo(get_defrag_command(cluster), warn=True, pty=True).get_simple_result()
    log.debug(result.stdout)
    if result.exited != 0:
        raise Exception(ERROR_DEFRAG_FAILED.format(code=result.exited))

    if procedure.get('dry_run', False):
        return

    alarms = node.sudo("etcdctl alarm list", pty=True).get_simple_out()
    if 'NOSPACE' not in alarms:
        log.debug("No etcd NOSPACE alarm is active")
        return

    log.debug(alarms)
    if procedure.get('auto_disalarm', True):
        raise Exception(ERROR_NOSPACE_ALARM_REMAINS)

    log.warning(WARN_NOSPACE_ALARM_REMAINS)


tasks = OrderedDict({
    "defrag": defrag,
})


class EtcdDefragAction(flow.TasksAction):
    def __init__(self) -> None:
        super().__init__('etcd_defrag', tasks, recreate_inventory=False)


def create_context(cli_arguments: List[str] = None) -> dict:
    cli_help = '''
    Script for etcd defragmentation. It works over SSH only and does not use Kubernetes API,
    so it can be used to recover etcd that has exceeded its storage quota.

    How to use:

    '''

    parser = flow.new_procedure_parser(cli_help, optional_config=True, tasks=tasks)

    context = flow.create_context(parser, cli_arguments, procedure='etcd_defrag')
    return context


def main(cli_arguments: List[str] = None) -> None:
    context = create_context(cli_arguments)
    flow.ActionsFlow([EtcdDefragAction()]).run_flow(context)


if __name__ == '__main__':
    main()
