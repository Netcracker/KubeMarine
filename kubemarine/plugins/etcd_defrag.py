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

import io

from kubemarine import plugins
from kubemarine.core import utils
from kubemarine.core.cluster import KubernetesCluster

PLUGIN_NAME = 'etcd-defrag'
CRONJOB_TEMPLATE = 'templates/plugins/etcd-defrag.yaml.j2'
DEFAULT_STORAGE_QUOTA_BYTES = 2147483648


def get_image(inventory: dict) -> str:
    """
    Image of etcd-defrag with the registry from `installation.registry` (also enriched from `plugin_defaults`).
    The same image is used by the CronJob and by the `etcd_defrag` procedure, whether or not the plugin is installed.
    """
    plugin = inventory['plugins'][PLUGIN_NAME]
    registry = plugin['installation'].get('registry')
    image: str = plugin['image']
    return f"{registry}/{image}" if registry else image


def get_storage_quota_bytes(inventory: dict) -> int:
    """
    Explicit `storageQuotaBytes`, otherwise the last `quota-backend-bytes` in etcd extraArgs, otherwise 2 GiB.
    """
    plugin = inventory['plugins'][PLUGIN_NAME]
    if plugin.get('storageQuotaBytes') is not None:
        return int(plugin['storageQuotaBytes'])

    extra_args = inventory['services']['kubeadm']['etcd']['local']['extraArgs']
    quotas = [arg['value'] for arg in extra_args if arg['name'] == 'quota-backend-bytes']
    if quotas:
        return int(quotas[-1])

    return DEFAULT_STORAGE_QUOTA_BYTES


def render_cronjob(cluster: KubernetesCluster) -> str:
    from kubemarine.core import defaults  # pylint: disable=cyclic-import

    inventory = cluster.inventory
    env = defaults.Environment(cluster.log, inventory)
    with utils.open_internal(CRONJOB_TEMPLATE) as stream:
        template = stream.read()

    return env.from_string(template).render(
        image=get_image(inventory),
        storage_quota_bytes=get_storage_quota_bytes(inventory),
        etcd_certs=cluster.globals['etcd']['default_arguments'],
    )


def apply_cronjob(cluster: KubernetesCluster) -> None:
    filename = 'etcd-defrag.yaml'
    data = render_cronjob(cluster)
    utils.dump_file(cluster.context, data, filename)
    plugins.apply_source(cluster, {
        'source': io.StringIO(data),
        'destination': f'/etc/kubernetes/{filename}',
    })
