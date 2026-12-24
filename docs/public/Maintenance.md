This section describes the features and steps for performing maintenance procedures on the existing Kubernetes cluster.

- [Prerequisites](#prerequisites)
- [Basics](#basics)
- [Provided Procedures](#provided-procedures)
    - [Kubemarine Migration Procedure](#kubemarine-migration-procedure)
      - [Software Upgrade Patches](#software-upgrade-patches)
    - [Upgrade Procedure](#upgrade-procedure)
    - [Backup Procedure](#backup-procedure)
    - [Restore Procedure](#restore-procedure)
    - [Add Node Procedure](#add-node-procedure)
    - [Remove Node Procedure](#remove-node-procedure)
    - [Operating System Migration](#operating-system-migration)
      - [OS Migration Compatibility](#os-migration-compatibility)
      - [OS Migration Limitations](#os-migration-limitations)
      - [OS Migration Preparation](#os-migration-preparation)
      - [OS Migration Steps](#os-migration-steps)
      - [Completing OS Migration](#completing-os-migration)
    - [Reconfigure Procedure](#reconfigure-procedure)
    - [Manage PSS Procedure](#manage-pss-procedure)
    - [Reboot Procedure](#reboot-procedure)
    - [Certificate Renew Procedure](#certificate-renew-procedure)
    - [Etcd Member Reunion](#etcd-member-reunion)
    - [Etcd Defrag Procedure](#etcd-defrag-procedure)
- [Procedure Execution](#procedure-execution)
    - [Procedure Execution From CLI](#procedure-execution-from-cli)
    - [Logging](#logging)
    - [Inventory Preservation](#inventory-preservation)
    - [Additional Parameters](#additional-parameters)
      - [Grace Period and Drain Timeout](#grace-period-and-drain-timeout)
      - [Images Prepull](#images-prepull)
- [Additional Procedures](#additional-procedures)
    - [Changing Calico Settings](#changing-calico-settings)
    - [Etcd Defragmentation](#etcd-defragmentation)
    - [Data Encryption in Kubernetes](/docs/internal/Hardening.md#data-encryption-in-kubernetes)
    - [Changing Cluster CIDR](#changing-cluster-cidr)
    - [Kubelet Server Certificate Approval](#kubelet-server-certificate-approval)
- [Common Practice](#common-practice)
  - [Security Hardening Guide](#security-hardening-guide)
  - [Worker Nodes Should be Managed by Kubelet](#worker-nodes-should-be-managed-by-kubelet)

# Prerequisites

Before you start any maintenance procedure, you must complete the following mandatory steps:

1. Verify the environment for compliance with the prerequisites described in the [Kubemarine Installation Prerequisites](Installation.md#prerequisites) section in _Kubemarine Installation Procedure_.
1. Ensure that all the nodes are up, online, and healthy (except dead nodes, when you trying to remove them). This applies to the new nodes as well as the existing nodes.
1. If using custom registries, make sure they are online, accessible from nodes, and you are able to download images from the registries.
1. If using custom RPM repositories, make sure they are online, accessible from nodes, and you are able to perform repository updates.
1. Prepare the latest actual **cluster.yaml** that should contain information about the current cluster state. For more information, refer to the [Kubemarine Inventory Preparation](Installation.md#inventory-preparation) section in _Kubemarine Installation Procedure_.

   **Note**: If you provide an incorrect config file, it can cause unknown consequences. For more information, refer to [Basics](#basics). 

1. Prepare **procedure.yaml** file containing the configuration for the procedure that you are about to perform. Each procedure has its own configuration format. Read documentation below to fill procedure inventory data.

# Basics

According to the Kubemarine concept, `cluster.yaml` is a reflection of the Kubernetes cluster state.
Therefore, any changes on the cluster must be reflected in `cluster.yaml` in the corresponding section to be consistent with the cluster state.
This is an important practice even if the `cluster.yaml` section or option is applicable only for the installation procedure because the particular `cluster.yaml` can be used for the reinstallation or reproduction of some cases.
For the changes that cannot be reflected in `cluster.yaml`, the appropriate comments can be used.

The maintenance of the cluster can be done in two scenarios:

- It can be performed using some Kubemarine procedure. In this case, Kubemarine does its best to keep `cluster.yaml` and the cluster consistent to each other.
- The cluster can be reconfigured manually. In this case, the user should also manually reflect the changes in the `cluster.yaml`.

# Provided Procedures

The information about the procedures for nodes is described in the following sections.

## Kubemarine Migration Procedure

The Kubemarine migration procedure allows you to automatically adopt your current Kubernetes cluster and **cluster.yaml** to a newer version of Kubemarine.
This procedure should always be considered when taking new versions of Kubemarine if it is going to be used on the existing clusters that are managed by the previous versions of Kubemarine.

Remember the following when upgrading Kubemarine:
* Inspect all Kubemarine intermediate tags if they require some additional steps for migration.
* Decide whether these steps should be applied.
* If the steps should be done manually, perform them.
  If they can be automated, checkout the necessary Kubemarine tag and apply the necessary *patches*.
  For more information, refer to the [Patch Identifiers](#patch-identifiers) section.

**Note**: As much as any other maintenance procedure, `migrate_kubemarine` can make the cluster temporarily unavailable.
**Note**: Rollback is not supported. To revert to previous Kubemarine version need to reinstall it.

#### Patch Identifiers

To know if the given Kubemarine tag provides any automatic patch, it is necessary to inspect its release notes.
Alternatively, it is possible to checkout this tag and call `migrate_kubemarine --list`.
The output contains zero or more *patch identifiers*, each listed on a new line.

To receive more information about the chosen patch, it is necessary to call `migrate_kubemarine --describe <patch identifier>`.

#### Migration Process

If called without arguments, `migrate_kubemarine` tries to apply all patches in the current tag.
Kubemarine applies the patches in a strict order, though it is possible to choose only a subset of patches or skip not necessary patches.
Use `migrate_kubemarine --force-apply <patches>` or `migrate_kubemarine --force-skip <patches>` correspondingly,
where, `<patches>` are the patch identifiers separated by comma.

### Kubemarine Migration Procedure Parameters

The procedure accepts optional positional argument with the path to the procedure inventory file.
You can find description and examples of the accepted parameters in the next sections.

The JSON schema for procedure inventory is available by [URL](/kubemarine/resources/schemas/migrate_kubemarine.json?raw=1).
For more information, see [Validation by JSON Schemas](Installation.md#inventory-validation).

### Software Upgrade Patches

The new Kubemarine version may have new recommended versions of different types of software in comparison to the old version.
To make the new Kubemarine and installed cluster consistent to each other, it is necessary to upgrade the corresponding software.

For each software, it is possible to supply additional parameters in the procedure configuration.
After each upgrade, the `cluster.yaml` is regenerated to reflect the actual cluster state.
Use the latest updated `cluster.yaml` configuration to further work with the cluster.

**Note**: The upgrade procedure is as much fine-grained as possible.
The cluster is unaffected if the upgrade is not relevant for the currently used Kubernetes version, OS family, container runtime, and so on.

#### Upgrade CRI Patch

The container runtime is upgraded by the `upgrade_cri` patch.
For more information, refer to [Packages Upgrade Patches](#packages-upgrade-patches).

The upgrade is performed node-by-node. The process for each node is as follows:
1. All the pods are drained from the node.
2. Containerd is upgraded.
3. All containers on the node are deleted.
4. The node is returned to the cluster for scheduling.

By default, node drain is performed using `disable-eviction=True` to ignore the PodDisruptionBudget (PDB) rules.
For more information, refer to the [Kubernetes Upgrade Task](#kubernetes-upgrade-task) section of the Kubernetes upgrade procedure.

The upgrade procedure is always risky, so you should plan a maintenance window for this procedure.
You may encounter issues that are similar to that of the [Kubernetes Upgrade Task](#kubernetes-upgrade-task) of the Kubernetes upgrade procedure.
In such a case, refer to the corresponding section in the [Troubleshooting Guide](Troubleshooting.md#failures-during-kubernetes-upgrade-procedure).

**Note**: All containers on the node are deleted after the upgrade.
Kubernetes re-creates all the pod containers.
However, your custom containers may be deleted, and you need to start them manually.

**Note**: [Grace Period and Drain Timeout](#grace-period-and-drain-timeout) additional parameters are also applicable.

#### Thirdparties Upgrade Patches

Patches that upgrade thirdparties have the following identifiers:
* `upgrade_crictl` - It upgrades the `/usr/bin/crictl` third-party, if necessary.
* `upgrade_calico` - It upgrades the `/usr/bin/calicoctl` third-party as part of the Calico plugin upgrade.
* `upgrade_etcdutl` - It upgrades the `/usr/bin/etcdutl` third-party, if necessary.


If the cluster is located in an isolated environment,
it is possible to specify the custom paths to new thirdparties with a similar syntax as in the `cluster.yaml`
as shown in the following snippet:
```yaml
upgrade:
  thirdparties:
    /usr/bin/calicoctl:
      source: "https://example.com/thirdparty.files/projectcalico/calico/{{
        plugins.calico.version }}/calicoctl-linux-amd64"
    /usr/bin/crictl.tar.gz:
      source: "https://example.com/thirdparty.files/kubernetes-sigs/cri-tools/{{
        globals.compatibility_map.software.crictl[services.kubeadm.kubernetesVersion].version
        }}/crictl-{{ globals.compatibility_map.software.crictl[services.kubeadm.kubernetesVersion].version }}-linux-amd64.tar.gz"
    /usr/bin/etcd.tar.gz: 
      source: "https://example.com/thirdparty.files/etcd-io/etcd/{{
        globals.compatibility_map.software.etcdutl[services.kubeadm.kubernetesVersion].version
        }}/etcd-{{ globals.compatibility_map.software.etcdutl[services.kubeadm.kubernetesVersion].version }}-linux-amd64.tar.gz"
```

This configuration replaces the configuration contained in the current `cluster.yaml`.

By default, it is not required to provide information about thirdparties.
They are upgraded automatically as required.
You can provide this information if you want to have better control over their versions.
Also, you have to explicitly provide thirdparties `source` if you have specified this information in the `cluster.yaml`.
It is because in this case, you take a full control over the thirdparties' versions and the defaults do not apply.

#### Packages Upgrade Patches

Patches that upgrade system packages have the following identifiers:
* `upgrade_cri` - It upgrades packages participating in the container runtime.
   For more information, refer to [Upgrade CRI Patch](#upgrade-cri-patch).
* `upgrade_haproxy` - It upgrades the Haproxy service on all balancers.
* `upgrade_keepalived` - It upgrades the Keepalived service on all balancers.

System packages such as containerd, haproxy, and keepalived are upgraded automatically as required.
You can influence the system packages' upgrade using the `packages` section as follows:

```yaml
upgrade:
  packages:
    associations:
      containerd:
        package_name:
          - 'containerd.io-1.6*'
```

The configuration from the procedure inventory is merged with the configuration in the `cluster.yaml`.

By default, it is not required to provide information about system packages through associations.
You can provide this information if you want to have better control over system packages' versions.
Also, you have to explicitly provide system packages' information if you have specified this information in the `cluster.yaml`.
It is because in this case, you take full control over the system packages and the defaults do not apply.

**Note**: Upgrade of Haproxy and Keepalived makes the cluster temporarily unavailable.

#### Plugins Upgrade Patches

Patches that upgrade the OOB plugins have the following identifiers:
* `upgrade_calico` - It upgrades the Calico plugin.
* `upgrade_nginx_ingress_controller` - It upgrades the NGINX Ingress Controller plugin.
* `upgrade_envoy_gateway` - It upgrades the Envoy Gateway plugin.
* `upgrade_kubernetes_dashboard` - It upgrades the Kubernetes dashboard plugin.
* `upgrade_local_path_provisioner` - It upgrades the Local Path Provisioner plugin.

The plugins are upgraded automatically,
but you can influence their upgrade using the `plugins` section as follows:

```yaml
upgrade:
  plugins:
    calico:
      node:
        image: 'calico/node:v3.25.1'
```

After applying, this configuration is merged with the plugins' configuration contained in the current **cluster.yaml**.

**Note**: If you have changed images for any of the plugins in the **cluster.yaml**,
it is required to explicitly specify new images in the procedure inventory for those plugins.
The configuration format for the plugins is the same.

## Upgrade Procedure

**Warnings**: 
* Follow Kubernetes upgrade best practises, like:
  * Have a number of replicas configured for Application Microservices
  * [Pod anti-affinity](https://kubernetes.io/docs/concepts/scheduling-eviction/assign-pod-node/#inter-pod-affinity-and-anti-affinity) rules should be configured to avoid placement of more than one pod replicas on the  same worker node
  * [PodDisruptionBudget](https://kubernetes.io/docs/tasks/run-application/configure-pdb) is configured for desired Deployments
  * https://kubernetes.io/docs/tasks/run-application/configure-pdb/#unhealthy-pod-eviction-policy is configured to _AlwaysAllow_
* API versions `extensions/v1beta1` and `networking.k8s.io/v1beta1` are not supported starting from Kubernetes 1.22 and higher. Need to update ingress to the new API `networking.k8s.io/v1`. More info: https://kubernetes.io/docs/reference/using-api/deprecation-guide/#ingress-v122
* Before starting the upgrade, make sure you make a backup. For more information, see the section [Backup Procedure](#backup-procedure).
* The upgrade procedure only maintains upgrading from one `supported` version to the higher `supported` version.
  The target version must also be the latest patch version supported by Kubemarine.
  For example, upgrade is allowed from v1.26.7 to v1.26.11, or from v1.26.7 to v1.27.8, or from v1.26.7 to v1.28.4 through v1.27.8,
  but not from v1.26.7 to v1.27.1 as v1.27.1 is not the latest supported patch version of Kubernetes v1.27.
* Once `upgrade` procedure is executed, it may not be restarted again without additional considerations. For example, once upgrade procedure reaches to the certain point, it changes the `cluster.yaml` file to reflect the updated k8s version. Hence, running upgrade procedure with updated `cluster.yaml` file and old `procedure.yaml` file may effectively mean k8s version downgrade, which KubeMarine does not allow. You may need to change the `cluster.yaml` file or `procedure.yaml` file accordingly to re-run the procedure.

### Upgrade Procedure Parameters

The procedure accepts required positional argument with the path to the procedure inventory file.
You can find description and examples of the accepted parameters in the next sections.

The JSON schema for procedure inventory is available by [URL](/kubemarine/resources/schemas/upgrade.json?raw=1).
For more information, see [Validation by JSON Schemas](Installation.md#inventory-validation).

#### Upgrade Plan

The upgrade procedure allows you to automatically update Kubernetes cluster and its core components to a new version. To do this, you must specify the `upgrade_plan` in the procedure config, and fill in the new version of the Kubernetes cluster you want to upgrade to. For example:

```yaml
upgrade_plan:
  - v1.18.8
  - v1.19.3
```

**Note**: Be sure to check the version string format and do not forget to specify the letter `v` at the beginning of the string.

**Note**: It is not possible to skip minor Kubernetes versions. For example, to upgrade from 1.18.8 to 1.20.2, you have to first upgrade to the intermediate 1.19.3 version.

After starting the upgrade procedure, the script validates the correctness of the entered upgrade plan. If it contains issues, the update does not start, and a message with the problem description is displayed. If there are no errors, the following log with loaded update plan is displayed:

```
Loaded upgrade plan: current ⭢ v1.16.12
Loading inventory file 'cluster.yaml'


------------------------------------------
UPGRADING KUBERNETES v1.18.8 ⭢ v1.19.3
------------------------------------------
```

The script upgrades Kubernetes versions one-by-one. After each upgrade, the **cluster.yaml** is regenerated to reflect the actual cluster state. Use the latest updated **cluster.yaml** configuration to further work with the cluster.

Additionally, Kubemarine cleans up the `/etc/kubernetes/tmp` directory before the upgrade, where kubeadm stores the [backup files](https://kubernetes.io/docs/tasks/administer-cluster/kubeadm/kubeadm-upgrade/#recovering-from-a-failure-state)
during the upgrade. For this reason, only the backups for the latest upgrade through Kubemarine are placed here after the upgrade procedure.

**Note**: It is not recommended to use the backup files for rolling back after the upgrade because it can follow an inconsistent state 
for `cluster.yaml`. Use the Kubemarine [backup](#backup-procedure) and [restore](#restore-procedure) procedures instead of manual restoration.

#### Upgrading Specific Nodes

**Note**: Kubemarine automatically determines already upgraded nodes and excludes them from the Kubernetes upgrade procedure. Use manual nodes specifying for updating in exceptional cases when the problem cannot be solved automatically. Also, if any of the nodes are not available, first remove the node from the cluster, instead of changing the list of nodes for the upgrade.

**Warning**: By manually specifying the nodes for the upgrade, you completely take control of yourself and bear all the consequences of an unsuccessful upgrade. 

In special cases, a situation may arise when you need to manually specify certain nodes that need to be upgraded. For such situations, a parameter, `upgrade_nodes`, is available in the procedure configuration. Within this parameter, list all the nodes that you want to upgrade. Specify the nodes in the same format in which they are specified in your main `cluster.yaml` config. 

For Example:

```yaml
upgrade_nodes:
  - name: worker-10
    address: 10.101.10.10
    internal_address: 192.168.101.10
    roles: [worker]
  - name: worker-11
    address: 10.101.10.11
    internal_address: 192.168.101.11
    roles: [worker]
```

A shortened format is also supported.

```yaml
upgrade_nodes:
  - worker-10
  - worker-11
```

Based on the example above, only the nodes `worker-10` and `worker-11` are updated, the rest are skipped.

**Note**: The nodes are excluded only from the Kubernetes upgrade. All other upgrade tasks like thirdparties, coredns, and so on are performed for all the nodes as they are. 

#### Nodes Saved Versions Before Upgrade

During the upgrade, a temporary file `/etc/kubernetes/nodes-k8s-versions.txt` is created on first control-plane node that saves the state and versions of the nodes prior to the initial upgrade.
If the procedure fails and certain nodes for the upgrade are not manually specified, the saved versions of the nodes before the upgrade are used to determine the initial state of the nodes.
In case of a successful upgrade of a node, the information about it is deleted from the state file so as to not upgrade it again.
If the entire update cycle completes successfully, this temporary file is deleted, and in further upgrades it is generated anew.
At the same time, there may be situations when this file interferes with a normal upgrade - in this case, you can erase it or use manually specified nodes for the upgrade.

#### Custom Settings Preservation for System Service

If the system service (`etcd`, `kube-apiserver`,`kube-controller`, `kube-scheduler`) configuration changes during the operation process, the changes should be reflected in the `kubeadm-config` configmap. Following is an example for `etcd`. Pay attention to the fact that the manifest file and configmap structure are different.

`/etc/kubernetes/manifests/etcd.yaml`:
```yaml
...
spec:
  containers:
  - command:
    - etcd
    - --heartbeat-interval=1000
    - --election-timeout=10000
...
```
`kubeadm-config` configmap:
```yaml
...
etcd:
  local:
    extraArgs:
      - name: heartbeat-interval
        value: "1000"
      - name: election-timeout
        value: "10000"
...
```

#### Thirdparties Upgrade Section and Task

If the cluster is located in an isolated environment, it is possible to specify the custom paths to new thirdparties with the same syntax as in the **cluster.yaml** as shown in the following script:

```yaml
v1.30.1:
  thirdparties:
      /usr/bin/kubeadm:
        source: https://example.com/thirdparty.files/kubernetes/kubeadm/v1.30.1/bin/linux/amd64/kubeadm
      /usr/bin/kubelet:
        source: https://example.com/thirdparty.files/kubernetes/kubelet/v1.30.1/bin/linux/amd64/kubelet
      /usr/bin/kubectl:
        source: https://example.com/thirdparty.files/kubernetes/kubectl/v1.30.1/bin/linux/amd64/kubectl
      /usr/bin/calicoctl:
        source: https://example.com/thirdparty.files/projectcalico/calico/v3.27.3/calicoctl-linux-amd64
```

This configuration replaces the configuration contained in the current **cluster.yaml**.

#### Kubernetes Upgrade Task

This task is required to actually upgrade the Kubernetes cluster to the next version.
The upgrade is performed node-by-node.
On each node, containerd is upgraded, if required.
After all the pods are drained from the node, the node is upgraded and finally returned to the cluster for scheduling.

By default, node drain is performed using `disable-eviction=True` to ignore the PodDisruptionBudget (PDB) rules. If you want to enforce PDB rules during the upgrade, set `disable-eviction` to False. However, in this case, the upgrade may fail if you are unable to drain the node due of PDB rules. `disable-eviction` works only for upgrades on Kubernetes versions >= 1.18. 
An example configuration to enforce PDB rules is as follows:

```yaml
upgrade_plan:
  - v1.30.1

disable-eviction: False # default is True
```

The upgrade procedure is always risky, so you should plan a maintenance window for this procedure. If you encounter issues during the Kubernetes cluster upgrade, refer to the [Troubleshooting guide](Troubleshooting.md#failures-during-kubernetes-upgrade-procedure).

**Note**: During the upgrade, some or all internal Kubernetes certificates are updated. Do not rely on upgrade procedure to renew all certificates. Check the certificates' expiration using the `cert_renew` procedure for every 3 months independently of the upgrades
and plan the certificates' renewal accordingly.

#### CoreDNS Upgrade Task

This task is executed to restore the required CoreDNS configuration.

**Warning**: To prevent the loss of the modified CoreDNS configuration (in case the configuration was modified by the cloud administrator and etc) - you must specify this CoreDNS configuration in the `cluster.yaml`, otherwise the configuration will be lost.

#### Packages Upgrade Section and Task

This inventory section contains the configuration to upgrade custom and system packages, such as containerd.
The system packages are upgraded by default, if necessary.
You can influence the system packages' upgrade and specify custom packages for the upgrade/installation/removal using the `packages` section as follows:

```yaml
v1.30.1:
  packages:
    remove:
      - curl
    install:
      - unzip
      - policycoreutils-python
    upgrade:
      - openssl
    associations:
      containerd:
        package_name:
          - 'containerd.io-1.6*'
```

The requested actions for custom packages are performed in the `packages` task. The configuration from the procedure inventory replaces the configuration specified in the `cluster.yaml`. If you do not want to lose the packages specified in the `cluster.yaml`, then it is necessary to copy them to the procedure inventory.

By default, it is not required to provide information about system packages through associations.
They are upgraded automatically as required.
You can provide this information if you want to have better control over system packages' versions, such as containerd.
Also, you have to explicitly provide system packages' information if you have specified this information in the `cluster.yaml`.
It is because in this case, you take full control over the system packages and the defaults do not apply.
The provided configuration for system packages is merged with configuration in the `cluster.yaml`.

**Note**: The system packages are updated in separate tasks. For example, the container runtime (containerd) is upgraded during the Kubernetes upgrade.

**Note**: During the container runtime upgrade, the containers may be broken, so all containers on the node are deleted after the upgrade.
Kubernetes re-creates all the pod containers. However, your custom containers may be deleted, and you need to start them manually.

#### Plugins Upgrade Section and Task

This task is required to upgrade OOB plugins and specified user plugins.

The OOB plugins are upgraded automatically if the supported versions are changed for them.
For more information about the supported versions, refer to [Supported Versions](Installation.md#supported-versions).

The previously configured custom plugins are also re-installed if the effectively resolved inventory configuration is changed for them.
For example, they may depend on Kubernetes version using [Dynamic Variables](Installation.md#dynamic-variables).

You can also configure your own plugins for the upgrade as follows:

```yaml
v1.30.1:
  plugins:
    example-plugin:
      installation:
        procedures:
          - template:
              source: /var/data/template.yaml.j2
              destination: /etc/example/configuration.yaml
              apply_required: true
              sudo: true
              destination_groups: ['control-plane']
              destination_nodes: ['worker-1']
              apply_groups: None
              apply_nodes: ['control-plane-1', 'worker-1']
              apply_command: 'testctl apply -f /etc/example/configuration.yaml'
```

You can also re-install custom or OOB plugins even without changes in the inventory configuration.

```yaml
v1.30.1:
  plugins:
    calico: {}
    example-plugin: {}
```

After applying, this configuration is merged with the plugins' configuration contained in the current `cluster.yaml`. Only the `installation` section for each plugin is overwritten, if specified.

**Note**: The plugins should be idempotent and it should be possible to install them several times. Also, note that plugins are installed over previously installed plugins, so they should perform the necessary clean-ups.

**Note**: If you have changed images for any of the OOB plugins in the `cluster.yaml`, it is required to explicitly specify new images in the procedure inventory for that particular plugin. The configuration format for OOB plugins is the same.

### Upgrade Procedure Tasks Tree

The `upgrade` procedure executes the following sequence of tasks:

* run_backup
* verify_upgrade_versions
* thirdparties
* prepull_images
* kubernetes
* kubernetes_cleanup
* packages
* plugins
* overview

**Note**: The backup procedure runs defore the upgrade as a part of the upgrade tasks. It stores the backup archive on control plane nodes in `/etc/kubemarine/backup.tar.gz` file. Pay attention, in case of seqential upgrade, the backup procedure runs only once to reduce time consumption.

## Backup Procedure

**Note**: Before starting the backup, make sure all nodes are online and accessible.

The backup procedure automatically saves the following entities:
* ETCD snapshot
* Files and configs from cluster nodes
* Kubernetes resources (if it's configured in procedure.yaml)

As a result of the procedure, you receive an archive with all the stored objects inside. The archive has approximately the following structure inside:

```text
backup-Jan-01-21-09-00-00.tar.gz
├── descriptor.yaml
├── cluster.yaml
├── ansible-inventory.ini
├── etcd.db
├── kubernetes_resources
│   ├── apiservices.apiregistration.k8s.io.yaml
│   ├── blockaffinities.crd.projectcalico.org.yaml
│   ├── ...
│   └── priorityclasses.scheduling.k8s.io.yaml
│   ├── default
│   │   ├── endpoints.yaml
│   │   ├── endpointslices.discovery.k8s.io.yaml
│   │   ...
│   │   ├── serviceaccounts.yaml
│   │   └── services.yaml
│   ├── ingress-nginx
│   │   ├── configmaps.yaml
│   │   ├── controllerrevisions.apps.yaml
│   │   ...
│   │   ├── secrets.yaml
│   │   └── serviceaccounts.yaml
│   ├── kube-node-lease
│   │   ├── leases.coordination.k8s.io.yaml
│   │   ├── secrets.yaml
│   │   └── serviceaccounts.yaml
│   ├── kube-public
│   │   ├── configmaps.yaml
│   │   ├── rolebindings.rbac.k8s.io.yaml
│   │   ...
│   │   ├── secrets.yaml
│   │   └── serviceaccounts.yaml
│   ├── kube-system
│   │   ├── configmaps.yaml
│   │   ├── controllerrevisions.apps.yaml
│   │   ...
│   │   ├── serviceaccounts.yaml
│   │   └── services.yaml
│   └── kubernetes-dashboard
│       ├── configmaps.yaml
│       ├── deployments.apps.yaml
│       ...
│       ├── serviceaccounts.yaml
│       └── services.yaml
└── nodes_data
    ├── balancer-1.tar.gz
    ├── control-plane-1.tar.gz
    ├── control-plane-2.tar.gz
    └── control-plane-3.tar.gz
```

### Backup Procedure Parameters

The procedure accepts optional positional argument with the path to the procedure inventory file.
You can find description and examples of the accepted parameters in the next sections.

The JSON schema for procedure inventory is available by [URL](/kubemarine/resources/schemas/backup.json?raw=1).
For more information, see [Validation by JSON Schemas](Installation.md#inventory-validation).

**Note**: There are some examples located in [procedure.yaml examples](/examples/procedure.yaml).

By default, no parameters are required. However, if necessary, you can specify custom.

#### backup_location Parameter

By default, the backup is placed into the workdirectory. However, if you want to specify a different location, you can specify it through `backup_location` parameter.
You can specify two types of path in it:
* The full path of the file, including the name. In this case, the file is saved to the specified path with the name you specified.
* Full path to the directory, without file name. In this case, the file is saved to the directory you specified, with the default name that contains the timestamp of the backup. For example:

```
  /home/centos/backup-{cluster_name}-20201214-162731.tar.gz
```

Also, the latest backup is stored on control plane nodes in the `/etc/kubemarine/backup.tar.gz` file.

#### etcd Parameters

You can specify the custom parameters for ETCD snapshot creation task. The following options are available:

* `source_node` - the name of the node to create snapshot from. The node must be a control-plane and have a ETCD data located on it.

Parameters example:

```yaml
backup_plan:
  etcd:
    source_node: control-plane-1
```

#### nodes Parameter

By default, the following files are backed up from all nodes in the cluster:

* /etc/resolv.conf
* /etc/hosts
* /etc/chrony.conf
* /etc/chrony/chrony.conf
* /etc/selinux/config
* /etc/systemd/system/kubelet.service
* /etc/containerd/config.toml
* /etc/containerd/certs.d
* /etc/crictl.yaml
* /etc/ctr/kubemarine_ctr_flags.conf
* /etc/haproxy/haproxy.cfg
* /etc/systemd/system/{haproxy_service_name}.service.d/{haproxy_service_name}.conf
* /etc/keepalived/keepalived.conf
* /etc/systemd/system/{keepalived_service_name}.service.d/{keepalived_service_name}.conf
* /usr/local/bin/check_haproxy.sh
* /etc/yum.repos.d/
* /etc/apt/sources.list.d/
* /etc/modules-load.d/
* /etc/audit/rules.d/
* /etc/kubernetes/
* /var/lib/kubelet/pki/
* /root/.kube/config

**Note**: If the file does not exist on the node, it is skipped without error.

**Note**: It is possible to backup not only files, but also directories.

If you need to add additional files for backup, or disable the default ones, you can specify this in the parameter `node` via key-value, where the key is the full file or directory path, and the value is the enable or exclude indicator. For example:

```yaml
backup_plan:
  nodes:
    /etc/resolv.conf: True
    /root: True
    /etc/hosts: False
```

#### kubernetes Parameter

The procedure can export any available Kubernetes resources from the cluster to yaml files. There are two types of resources - namespaced and non-namespaced. If you need to export resources, you can specify which ones you need. By default, **no** resources from **all** namespaces are exported.

**Note**: If the specified resource is missing, it is skipped without an error.

For the namespaced resources, you can specify the namespaces from which to export, as well as the full names of the resources to be exported. For example:
```yaml
backup_plan:
  kubernetes:
    namespaced_resources:
      namespaces:
        - default
        - kube-system
      resources:
        - secrets
        - services
        - serviceaccounts
```

Moreover, if you need to export everything, you can specify the special word `all`, as is follows:
```yaml
backup_plan:
  kubernetes:
    namespaced_resources:
      namespaces: all
      resources: all
```

For the non-namespaced resources, you can specify only full names of the resources to be exported. For example:

```yaml
backup_plan:
  kubernetes:
    nonnamespaced_resources:
      - secrets
      - services
      - serviceaccounts
```

Another example:
```yaml
backup_plan:
  kubernetes:
    nonnamespaced_resources: all
```

If you do not specify `backup_plan.kubernetes`, the following configuration will be used:
```yaml
backup_plan:
  kubernetes:
    namespaced_resources:
      namespaces: all
      resources: []
    nonnamespaced_resources: []
```

### Backup Procedure Tasks Tree

The `backup` procedure executes the following sequence of tasks:

* verify_backup_location
* export
  * inventory
    * cluster_yaml
    * ansible_inventory
  * lists
    * rpms
    * hostname
  * nodes
  * etcd
  * cluster_version
  * kubernetes
* make_descriptor
* pack


## Restore Procedure

**Note**: Before starting the restore, make sure that all nodes are online and accessible.

**Note**: The topology of the cluster being restored must be the same as the topology of the cluster from which the backup was created. Everything should be the same, down to the names and addresses of the nodes, their amounts and roles. If they differ, then it is recommended to perform manual recovery using the backed up Kubernetes resources from your backup archive.

**Note**: It is not necessary to define cluster.yaml for the restore procedure. In case of a missing or empty cluster, the yaml is retrieved from the backup archive.

The restore procedure automatically restores the following parts of the cluster:

* Thirdparties
* Nodes files and configs
* ETCD database

After recovery, the procedure reboots all cluster nodes.

### Restore Procedure Parameters

The procedure accepts required positional argument with the path to the procedure inventory file.
You can find description and examples of the accepted parameters in the next sections.

The JSON schema for procedure inventory is available by [URL](/kubemarine/resources/schemas/restore.json?raw=1).
For more information, see [Validation by JSON Schemas](Installation.md#inventory-validation).

**Note**: There are some examples located in [procedure.yaml examples](/examples/procedure.yaml).

To start the procedure, you must mandatory specify `backup_location` parameter. Other parameters are optional, if necessary, you can also specify them.


#### backup_location Parameter

You need to specify the required path to the file with the backup - the recovery is performed from it.

Example:

```
backup_location: /home/centos/backup-{cluster_name}-20201214-162731.tar.gz
source_node: ''
```

If `source_node` parameter is set, the backup archive will be used from that control plane node. The `backup_location` must be set accordingly because it needs the location on control plane node, e.g.: [full-restore_with_source_node.yaml](/examples/procedure.yaml/full-restore_with_source_node.yaml)

#### etcd Parameters

By default, ETCD restore does not require additional parameters, however, if required, the following are supported:

* image - the full name of the ETCD image, including the registry address. On its basis, the restoration is performed.
* certificates - ETCD certificates. You can specify some certificates, or specify them all. Certificates should be presented on all nodes.

#### thirdparties Parameter

The procedure recovers thirdparties based on the `cluster.yaml`. If rpm thirdparties outdated or incorrect, specify the correct ones in this section, in the same format. For example:

```yaml
restore_plan:
  thirdparties:
    /usr/bin/kubeadm:
      source: https://dl.k8s.io/v1.18.8/bin/linux/amd64/kubeadm
    /usr/bin/kubelet:
      source: https://dl.k8s.io/v1.18.8/bin/linux/amd64/kubelet
    /usr/bin/kubectl:
      source: https://dl.k8s.io/v1.18.8/bin/linux/amd64/kubectl
    /usr/bin/calicoctl:
      source: https://github.com/projectcalico/calicoctl/releases/download/v3.14.1/calicoctl-linux-amd64
```

**Note**: The version must match the version of Kubernetes indicated in the `cluster.yaml`.


### Restore Procedure Tasks Tree

The `restore` procedure executes the following sequence of tasks:

* prepare
  * stop_cluster
* restore
  * dns
    * resolv_conf
  * thirdparties
* import
  * nodes
  * etcd
* reboot


## Add Node Procedure

The `add_node` procedure allows you to add new nodes to an existing Kubernetes cluster. It is possible to add several nodes at a time.
Each node can have different combination of roles.

The procedure works as shown in the following table:

|Case|Expected Result|Important Note|
|---|---|---|
|Add load balancer|A new load balancer is configured. If `vrrp_ip` is present, then all the Keepalived nodes are reconfigured and restarted.|Kubernetes installation should not start. Keepalived installation should start only if `vrrp_ip` is present.|
|Add load balancer + Keepalived|A new load balancer is configured. Keepalived is installed and configured on all the load balancers.|Kubernetes installation should not start.|
|Add control-plane|Kubernetes is installed only on a new node. A new control-plane is added to the Kubernetes cluster, and all Haproxy nodes are reconfigured and restarted.|Haproxy and Keepalived installation should not start.|
|Add worker|Kubernetes is installed only on a new node. A new worker is added to the Kubernetes cluster, and all Haproxy nodes are reconfigured and restarted.|Haproxy and Keepalived installation should not start.|

Also pay attention to the following:

* Thirdparties, if any, should be installed only on new nodes. They should not be installed or updated on other nodes.
* Packages should be installed only on new nodes, and can be upgraded if the upgrade is available. Nodes that are already present in the cluster should not install or update the packages. Before running the procedure, refer to the details about the `cache_versions` option under `associations` section in the installation procedure. 
* Configs should be generated and applied only to new nodes. The only exceptions are balancers and Keepalived.
* Plugins are not reinstalled.
* System configurations like `selinux`, `modprobe`, `sysctl`, and others should be verified and configured only on new nodes.
* Only new nodes can be rebooted.
* The file `/etc/hosts` is updated and uploaded to all nodes in the cluster.
* If there are some offline workers during the procedure, you should exclude `prepare.dns.etc_hosts` task and update `/etc/hosts` on new nodes manually.
* Once the `add_node` procedure is executed, it may not be restarted again without additional considerations. For example, once add node procedure completes (even with one task), it changes the `cluster.yaml` file to reflect the added node. Hence, running add node procedure with updated `cluster.yaml` file and old `procedure.yaml` file may effectively mean adding already added node, which KubeMarine does not allow. You may need to change the `cluster.yaml` file or `procedure.yaml` file accordingly to re-run procedure.

**Note**: It is not possible to change a node's role by adding an existing node again with a new role. You have to remove the node and add it again.

**Warning**: To prevent the loss of the modified CoreDNS configuration (in case the configuration was modified by the cloud administrator and etc) - you must specify this CoreDNS configuration in the `cluster.yaml`, otherwise the configuration will be lost.

### Configuring Add Node Procedure

The procedure accepts required positional argument with the path to the procedure inventory file.

The JSON schema for procedure inventory is available by [URL](/kubemarine/resources/schemas/add_node.json?raw=1).
For more information, see [Validation by JSON Schemas](Installation.md#inventory-validation).

The `nodes` configuration format for specifying new nodes is the same as that of the installation procedure. For more information, refer to [Kubemarine Inventory Nodes](Installation.md#nodes) section in _Kubemarine Installation Procedure_.

The following example demonstrates the configuration of two nodes for adding:

```yaml
nodes:
  - name: "lb"
    internal_address: "192.168.0.1"
    roles: ["balancer"]
  - name: "control-plane"
    internal_address: "192.168.0.2"
    roles: ["control-plane"]
```

**Note**:

* The connection information for new nodes can be used from defaults as described in the [Kubemarine Inventory Node Defaults](Installation.md#node_defaults) section in _Kubemarine Installation Procedure_. If the connection information is not present by default, define the information in each new node configuration.
* If you intend to add a new `balancer` node with VRRP IP, and have previously not configured the `vrrp_ips` section, you need to do the following preliminarily:
  * And the section to the main `cluster.yaml`.
  * If you already have balancers without VRRP IPs, reconfigure the balancers and DNS,
    for example, using `kubemarine install --tasks prepare.dns.etc_hosts,deploy.loadbalancer.haproxy.configure,deploy.loadbalancer.keepalived,deploy.coredns`.
* If you intend to add a new `balancer` node with VRRP IP, and have previously configured the `vrrp_ips` section in the `cluster.yaml` with the `hosts` subsection, then add the new balancer node to the `vrrp_ips.*.hosts` section in the `cluster.yaml` in the same way as the old balancer nodes if this new node has to share the same VRRP IP address.

For example, if you want `new-balancer-node-1` to be added to a subset of balancer nodes that share VRRP IP `192.168.0.100`:

```
vrrp_ips:
- hosts:
  - name: balancer-node-1
    priority: 254
  - name: balancer-node-2
    priority: 253
  - name: new-balancer-node-1
  ip: 192.168.0.100
```

It may be useful, if you have some VRRP IPs working at different subsets of balancer nodes. If you have one VRRP IP and all the balancer nodes must share it, just remove the `hosts` section from `vrrp_ips`.

### Add Node Tasks Tree

The `add_node` procedure executes the following sequence of tasks:

* cache_packages
* prepare
  * check
    * sudoer
    * system
    * cluster_installation
  * dns
    * hostname
    * etc_hosts
    * resolv_conf
  * package_manager
    * configure
    * disable_unattended_upgrades
    * manage_packages
  * ntp
    * chrony
    * timesyncd
  * system
    * setup_selinux
    * setup_apparmor
    * disable_firewalld
    * disable_swap
    * modprobe
    * sysctl
    * audit
      * install
      * configure
  * **cri**
    * **install** 
    * **configure**
  * thirdparties
* deploy
  * loadbalancer
    * haproxy
      * install
      * configure
    * keepalived
      * install
      * configure
  * kubernetes
    * reset
    * install
    * prepull_images
    * init (as join)
    * audit
  * coredns
  * plugins
* overview

## Remove Node Procedure

The `remove_node` procedure removes nodes from the existing Kubernetes cluster. It is possible to remove several nodes with different combination of roles at a time. 

The procedure works as follows:

|Case|Expected Result|Important Note|
|---|---|---|
|Remove load balancer|Haproxy and Keepalived are disabled on removed nodes. Keepalived is reconfigured on all balancers.|Keepalived installation should not start.|
|Remove control-plane|Kubernetes node is deleted from the cluster and Haproxy is reconfigured on all balancers.|Haproxy and Keepalived installation should not start. Keepalived should not be reconfigured.|
|Remove worker|Kubernetes node is deleted from the cluster and Haproxy is reconfigured on all balancers.|Haproxy and Keepalived installation should not start. Keepalived should not be reconfigured.|

Also pay attention to the following:

* The `vrrp_ips` section is not touched.
  If it specifies some hosts to enable the Keepalived on, and some of these hosts no longer exist,
  such hosts are ignored with warnings.
* The file `/etc/hosts` is updated and uploaded to all remaining nodes in the cluster. The control plane address may change.
* This procedure only removes nodes and does not restore nodes to their original state. Packages, configurations, and Thirdparties are also not deleted.
* If there are some offline workers during the procedure, you should exclude `update.etc_hosts` task.
* Once the `remove_node` procedure is executed, it may not be restarted again without additional considerations. For example, once the remove node procedure completes (even with one task), it changes the `cluster.yaml` file to reflect the removed node. Hence, running remove node procedure with the updated `cluster.yaml` file and old `procedure.yaml` file may effectively mean removing non-existent node, which KubeMarine does not allow. You may need to change `cluster.yaml` file or `procedure.yaml` file accordingly to re-run procedure.

Removing a node from a Kubernetes cluster is done in the following order:

1. Pods are gracefully evacuated.
1. The ETCD member is stopped and removed from the ETCD cluster.
1. Kubelet is stopped.
1. ETCD and Kubernetes data is deleted.
1. Containers are stopped and deleted. Images are deleted and container runtime is entirely pruned. 
1. Kubernetes node is deleted from the Kubernetes cluster.

**Warning**: To prevent the loss of the modified CoreDNS configuration (in case the configuration was modified by the cloud administrator and etc) - you must specify this CoreDNS configuration in the `cluster.yaml`, otherwise the configuration will be lost.

### Configuring Remove Node Procedure

The procedure accepts required positional argument with the path to the procedure inventory file.

The JSON schema for procedure inventory is available by [URL](/kubemarine/resources/schemas/remove_node.json?raw=1).
For more information, see [Validation by JSON Schemas](Installation.md#inventory-validation).

To remove nodes, it is possible to use the configuration format similar to installation or adding. For more information, refer to [Kubemarine Inventory Nodes](Installation.md#nodes) section in _Kubemarine Installation Procedure_.

For example:

```yaml
nodes:
  - name: "lb"
    internal_address: "192.168.0.1"
    roles: ["balancer"]
  - name: "control-plane"
    internal_address: "192.168.0.2"
    roles: ["control-plane"]
```

However, it is allowed to use a simple configuration, where only the node `name` is present.

For example:

```yaml
nodes:
  - name: "lb"
  - name: "control-plane"
```

### Remove Node Tasks Tree

The `remove_node` procedure executes the following sequence of tasks:

* loadbalancer
  * remove
    * haproxy
    * keepalived
  * configure
    * haproxy
    * keepalived
* update
  * etc_hosts
  * coredns
  * plugins
* remove_kubernetes_nodes
* overview

## Operating System Migration

This section describes how to change the operating system (OS) of the nodes in a running cluster, either to another distributive or to another version of the same distributive.

Kubemarine does not change the OS of a node in place. Each node is replaced using the [Remove Node](#remove-node-procedure) and [Add Node](#add-node-procedure) procedures. This section describes only the additional steps and limitations that apply during the OS migration. For details about the procedures, refer to their sections.

The time during which the cluster contains nodes with both the source OS and the target OS is called the mixed-OS period.

**Warning**: Plan the migration so that it can be completed without long interruptions. Do not run other maintenance procedures, change the Kubernetes version, or change the Kubemarine version during the mixed-OS period.

### OS Migration Compatibility

Use one Kubemarine release for the whole migration. This release must support the source OS, the target OS, and the current Kubernetes version of the cluster. Check the documentation and configuration **of the selected release**, not of the latest one:

* Supported OS versions are listed in [Prerequisites for Cluster Nodes](Installation.md#prerequisites-for-cluster-nodes) and in `compatibility_map.distributives` of [globals.yaml](/kubemarine/resources/configurations/globals.yaml).
* Supported Kubernetes versions are listed in [kubernetes_versions.yaml](/kubemarine/resources/configurations/compatibility/kubernetes_versions.yaml).

If no release supports all of them, first complete a separate supported change, for example, a Kubernetes upgrade. If the cluster was last managed by a different Kubemarine release, complete the [Kubemarine Migration Procedure](#kubemarine-migration-procedure) before the OS migration.

Also make sure that the plugins, the applications, and their storage and network drivers support the target OS.

### OS Migration Limitations

The following limitations apply during the mixed-OS period. Some of them apply only if the source OS and the target OS belong to different OS families, as listed in the [associations](Installation.md#associations) section. The OS family does not always match the distributive name. For example, Ubuntu 22.04 → 24.04 is a migration within the same `debian` family, while Ubuntu 24.04 → 26.04 (`debian` → `ubuntu26.04`) and RHEL-based 8 → 9 (`rhel8` → `rhel9`) are migrations between different OS families.

|Area|Different versions, same OS family|Different OS families|
|---|---|---|
|`check_iaas`|Check `008 Distributive` returns a warning. Checks `013 Package Repositories` and `014 Package Availability` can return warnings for the nodes with the source OS, because their repositories differ from the ones in `cluster.yaml`.|Checks `008 Distributive` and `013 Package Repositories` return warnings. If the repositories are specified directly in `cluster.yaml`, check `014 Package Availability` fails, because they use the format of the target OS package manager. If the repositories are specified as a path to a file, check `014` returns warnings for the nodes with the source OS.|
|`check_paas`|Package version checks `205` and `206` fail.|Package version checks `205` and `206` fail.|
|Package versions|Versions of installed packages are not cached. New nodes use the package versions from the inventory or the Kubemarine defaults.|Same as for the same OS family.|
|`backup`|No limitation.|The procedure fails.|
|`upgrade`, `migrate_kubemarine`|Not blocked, but must not be run.|Blocked with the [KME0012](Troubleshooting.md#kme0012-procedure-restricted-by-os-family-compatibility) error.|
|`associations`|The same OS family section is used for all nodes.|Associations that are not under an OS family section cause an error.|

Investigate every other warning or failure before you continue. Package versions and package availability cannot be verified reliably during the mixed-OS period, so check them manually on the new nodes.

### OS Migration Preparation

Complete the following steps before you replace the first node:

1. Run `check_iaas` and `check_paas`. Fix all failures, and save the reports as a baseline.
1. Select the replacement method:
   * **Add first** (preferred): add a new node with the target OS, then remove the old node. The capacity is not reduced, but the new node must have a unique name and addresses.
   * **Remove first**: remove the old node, reinstall it with the target OS, and add it again with the same name and addresses. The capacity and fault tolerance are reduced until the node is added again. For example, with three control planes, the failure of one more etcd member stops etcd. Do not use this method if the cluster has a single control plane.
1. For each node, save the configuration that is lost when the node is removed or reinstalled:
   * Labels, taints, and annotations that were added manually. Specify the labels and taints in the `add_node` procedure inventory, and add the annotations manually after the node is added.
   * Mount settings of additional disks. Kubemarine does not format or mount disks, so configure the mounts on the target OS before you run `add_node`.
   * Data that is stored on the node, for example, local persistent volumes. Migrate it with the tools recommended for each application.
1. If the node names or addresses change, update the references to them in `cluster.yaml`, for example, in `vrrp_ips`, and in external systems.
1. Update the inventory for the target OS, as described in [Updating the Inventory for the Target OS](#updating-the-inventory-for-the-target-os).
1. Create the backups, as described in [OS Migration Backups](#os-migration-backups).

**Warning**: Removing a control plane deletes the contents of `/var/lib/etcd`, even if a separate disk is mounted there.

#### Updating the Inventory for the Target OS

`add_node` uses the current `cluster.yaml` to configure the new nodes. Therefore, **update the OS-specific settings before you add the first node with the target OS**, not at the end of the migration. Save a copy of the original `cluster.yaml` first.

|Setting|Required action|
|---|---|
|`services.packages.package_manager`|Replace the repositories with the repositories for the target OS, in the format of its package manager.|
|`services.packages.install`, `upgrade`, `remove`|Replace the package names and versions with the ones for the target OS.|
|`services.packages.associations`|If the OS families are different, specify custom values under the sections of both OS families. If the OS family is the same, make sure that the values are correct for the target OS. Because the package versions are not cached, specify the required versions explicitly.|
|`services.kubeadm_kubelet.resolvConf`|Make sure that the value is correct for the target OS. Specify `/etc/resolv.conf` only if this file is configured statically on the target OS, and not if it is managed by `systemd-resolved`. For more information, refer to the [kubelet resolvConf configuration](Installation.md#kubelet-resolvconf-configuration) section in the _Kubemarine Installation Procedure_.|
|`vrrp_ips`|Network interface names often change with the OS. If an interface is specified, make sure that it exists on the balancers with the target OS.|
|`node_defaults`|If the connection user or key is different on the target OS, specify it for each new node. Do not change the default value while the nodes with the source OS use it.|

Also make sure that the other custom settings, for example, in `services.ntp`, `services.modprobe`, `services.sysctl`, `services.kernel_security`, and `services.cri`, are supported on the target OS.

**Warning**: After the repositories and packages are changed, the inventory is no longer suitable for configuring the nodes with the source OS. Until the migration is finished, use it only for the checks and the `add_node` and `remove_node` procedures.

**Warning**: Do not use `--without-act` with the working `cluster.yaml` as a dry run of `add_node` or `remove_node`. The tasks are not executed, but `cluster.yaml` is still updated.

#### OS Migration Backups

Before you add the first node with the target OS, run the [Backup Procedure](#backup-procedure) and back up the application data.

If the OS families are different, the Backup Procedure is not available during the mixed-OS period. Instead, create an etcd snapshot **before each node replacement**. Run the following commands as the `root` user on a control plane that is not being replaced, where `<INTERNAL_IP>` is its internal address:

```bash
SNAPSHOT=os-migration-snapshot-$(date +%Y%m%d%H%M%S).db
etcdctl snapshot save /var/lib/etcd/${SNAPSHOT} --endpoints=https://<INTERNAL_IP>:2379
mv /var/lib/etcd/${SNAPSHOT} /root/
```

The timestamp in the file name keeps the snapshots of the previous replacements.

Copy the snapshot outside the cluster nodes. Also keep the backups of `/etc/kubernetes/pki` and, if encryption at rest is enabled, of the encryption configuration and keys, because an etcd snapshot does not contain them.

### OS Migration Steps

Replace the nodes in the following order:

1. Workers
1. Balancers
1. Control planes

If a node has several roles, replace it at the stage of its last role in this list. Start with one worker that has no critical workload or local data. Several workers can be replaced at a time if the capacity allows this. Replace balancers and control planes **one at a time**.

For each node:

1. Before you remove a worker, cordon it. The `remove_node` procedure restarts CoreDNS before it drains the node, and the restarted pods must not be scheduled on this node. Before you remove a balancer with VRRP, move the VRRP IP to another balancer, for example, by running `systemctl stop keepalived` on the balancer being removed, and check that the IP is assigned to another balancer.
1. Replace the node with the selected method using the [Add Node](#add-node-procedure) and [Remove Node](#remove-node-procedure) procedures. With the "remove first" method, make sure that the node data is copied outside the node before you reinstall the OS.
1. Check that the new node has the expected OS, labels, and taints, and add the saved annotations. Check the package versions and the mount points manually.
1. Run the IAAS and PAAS checks, and compare the results with the baseline and [OS Migration Limitations](#os-migration-limitations). Continue with the next node only when there are no unexpected results.

**Warning**: Do not restore a backup created on the source OS to nodes with the target OS, because the [Restore Procedure](#restore-procedure) restores OS-specific files. To restore etcd from a snapshot created during the mixed-OS period, refer to [Manual Etcd Restoration from a Snapshot](Troubleshooting.md#manual-etcd-restoration-from-a-snapshot).

### Completing OS Migration

1. Remove the source OS settings from `cluster.yaml`, for example, associations and connection parameters.
1. Run the IAAS and PAAS checks. The results caused by the mixed-OS period must no longer be present.
1. Run the [Backup Procedure](#backup-procedure) to create a new full backup of the migrated cluster.

## Reconfigure Procedure

This procedure is aimed to reconfigure the cluster.

It is supposed to reconfigure the cluster as a generalized concept described by the inventory file.
Though, currently the procedure supports to reconfigure only Kubeadm-managed settings, and `services.sysctl`.
If you are looking for how to reconfigure other settings, consider the following:

- Probably some other [maintenance procedure](#provided-procedures) can do the task.
- Some [installation tasks](Installation.md#tasks-list-redefinition) can reconfigure some system settings without full redeploy of the cluster.

**Basic prerequisites**:

- Make sure to follow the [Basics](#basics).
- Before starting the procedure, consider making a backup. For more information, see the section [Backup Procedure](#backup-procedure).

### Reconfigure Procedure Parameters

The procedure accepts required positional argument with the path to the procedure inventory file.
You can find description and examples of the accepted parameters in the next sections.

The JSON schema for procedure inventory is available by [URL](/kubemarine/resources/schemas/reconfigure.json?raw=1).
For more information, see [Validation by JSON Schemas](Installation.md#inventory-validation).

**Common Considerations**

Each section from the procedure inventory is merged with the corresponding section in the main **cluster.yaml**,
and the related services are reconfigured based on the resulting inventory.

Additionally, it is possible to supply empty section describing a particular service for most services.
This does not introduce new changes in the **cluster.yaml**, but still triggers the reconfiguring,
and thus allows to make the cluster and the inventory consistent to each other.

Also, Kubemarine detects effectively changed settings of the services, if ones depend on the others, and reconfigures the dependent services accordingly.

#### Reconfigure Kubeadm

The following Kubeadm-managed sections can be reconfigured:

- `services.kubeadm.apiServer`
- `services.kubeadm.apiServer.certSANs`
- `services.kubeadm.scheduler`
- `services.kubeadm.controllerManager`
- `services.kubeadm.etcd.local.extraArgs`
- `services.kubeadm_kubelet`
- `services.kubeadm_kube-proxy`
- `services.kubeadm_patches`

For more information, refer to the description of these sections:

- [kubeadm](Installation.md#kubeadm)
- [kubeadm_kubelet](Installation.md#kubeadm_kubelet)
- [kubeadm_kube-proxy](Installation.md#kubeadm_kube-proxy)
- [kubeadm_patches](Installation.md#kubeadm_patches)

Example of procedure inventory that reconfigures all the supported sections:

<details>
  <summary>Click to expand</summary>

```yaml
services:
  kubeadm:
    apiServer:
      certSANs:
        - k8s-lb
      extraArgs:
        - name: enable-admission-plugins
          value: NodeRestriction,PodNodeSelector
        - name: profiling
          value: "false"
        - name: audit-log-path
          value: /var/log/kubernetes/audit/audit.log
        - name: audit-policy-file
          value: /etc/kubernetes/audit-policy.yaml
        - name: audit-log-maxage
          value: "30"
        - name: audit-log-maxbackup
          value: "10"
        - name: audit-log-maxsize
          value: "100"
    scheduler:
      extraArgs:
        - name: profiling
          value: "false"
    controllerManager:
      extraArgs:
        - name: profiling
          value: "false"
        - name: terminated-pod-gc-threshold
          value: "1000"
    etcd:
      local:
        extraArgs:
          - name: heartbeat-interval
            value: "1000"
          - name: election-timeout
            value: "10000"
  kubeadm_kubelet:
    protectKernelDefaults: true
  kubeadm_kube-proxy:
    conntrack:
      min: 1000000
  kubeadm_patches:
    apiServer:
      - groups: [control-plane]
        patch:
          max-requests-inflight: 500
      - nodes: [master-3]
        patch:
          max-requests-inflight: 600
    etcd:
      - nodes: [master-1]
        patch:
          snapshot-count: 110001
      - nodes: [master-2]
        patch:
          snapshot-count: 120001
      - nodes: [master-3]
        patch:
          snapshot-count: 130001
    controllerManager:
      - groups: [control-plane]
        patch:
          authorization-webhook-cache-authorized-ttl: 30s
    scheduler:
      - nodes: [master-2,master-3]
        patch:
          profiling: true
    kubelet:
      - nodes: [worker5]
        patch:
          maxPods: 100
      - nodes: [worker6]
        patch:
          maxPods: 200
```

</details>

The above configuration is merged with the corresponding sections in the main **cluster.yaml**,
and the related Kubernetes components are reconfigured based on the resulting inventory.

In this way it is not possible to delete some property,
allowing the corresponding Kubernetes component to fall back to the default behaviour.
This can be worked around by manual changing of the `cluster.yaml`
and running the `reconfigure` procedure with **empty** necessary section.
For example, you can delete the entry named `election-timeout` from `services.kubeadm.etcd.local.extraArgs` in **cluster.yaml**
and then run the procedure with the following procedure inventory:

```yaml
services:
  kubeadm:
    etcd: {}
```

**Note**: It is not possible to delete default parameters offered by Kubemarine.

**Note**: The mentioned hint to delete custom properties is not enough for `services.kubeadm_kube-proxy` due to existing restrictions of Kubeadm CLI tool.
One should additionally edit the `kube-proxy` ConfigMap and set the value that is considered the default.

**Note**: Passing of empty `services.kubeadm.apiServer` section reconfigures the `kube-apiserver`,
but does not write new certificate.
To **additionally** write new certificate, pass the desirable extra SANs in `services.kubeadm.apiServer.certSANs`.

**Restrictions**:

- Very few options of `services.kubeadm_kubelet` section can be reconfigured currently.
  To learn exact set of options, refer to the JSON schema.
- Some properties cannot be fully redefined.
  For example, this relates to some settings in `services.kubeadm.apiServer`.
  For details, refer to the description of the corresponding sections in the installation guide.

**Basic flow**:

If the procedure affects the particular set of Kubernetes components, all the components are reconfigured on each relevant node one by one.
The flow proceeds to the next nodes only after the affected components are considered up and ready on the reconfigured node.
Control plane nodes are reconfigured first.

Working `kube-apiserver` is not required to reconfigure control plane components (more specifically, to change their static manifests),
but required to reconfigure kubelet and kube-proxy.

#### Reconfigure sysctl

The `reconfigure` procedure allows to supply new kernel parameters or change the existing ones
in the same format, and with the same caveats, as for the installation procedure.
For more information, refer to [sysctl](Installation.md#sysctl).

It is also possible to trigger reconfiguring using empty `services.sysctl` section:

```yaml
services:
  sysctl: {}
```

**Note**: kernel parameters can also be reconfigured using [patches](#append-patches).

**Warning**: Be careful with these settings, they directly affect the hosts operating system.

**Warning**: In comparison to the installation procedure, the new parameters are validated, but reboot is not scheduled.
To make sure that the new settings are preserved after reboot, perform the reboot using [Reboot Procedure](#reboot-procedure),
and run PaaS check, namely [232 Kernel Parameters Configuration](Kubecheck.md#232-kernel-parameters-configuration).

#### Disable resolv.conf KubeMarine management

Sometimes you may want to stop Kubemarine from managing `/etc/resolv.conf` on your cluster nodes—for example, if you want to revert to the DNS configuration provided via DHCP. In this case, you can use the `reconfigure` procedure to remove the immutable attribute from `/etc/resolv.conf` and restore the original content generated by **systemd‑resolved** or **NetworkManager**.

To disable Kubemarine management of `/etc/resolv.conf`, run the `reconfigure` procedure with the following configuration:
```yaml
services:
  resolv.conf: {}
```

**Note:**
* If you simply want to modify the `/etc/resolv.conf` configuration that Kubemarine provides, edit `cluster.yaml` directly and invoke the `install` procedure with the task `prepare.dns.resolv_conf`.

### Append Patches

It is possible to **append** new [patches](Installation.md#patches) to the main **cluster.yaml**, and trigger reconfiguring of the corresponding services.

The following sections are supported in the new patches:
- `services.sysctl`

Since the new patches are appended, the same settings have precedence in the last patch of the procedure inventory if overridden few times for the same node.

### Reconfigure Procedure Tasks Tree

The `reconfigure` procedure executes the following sequence of tasks:

- prepare
  - system
    - sysctl
- deploy
  - kubernetes
    - reconfigure

## Manage PSS Procedure

The manage PSS procedure allows:
* enable/disable PSS
* change default settings
* change exemptions
* set PSS labels on namespaces

### Configure Manage PSS Procedure

The procedure accepts required positional argument with the path to the procedure inventory file.

The JSON schema for procedure inventory is available by [URL](/kubemarine/resources/schemas/manage_pss.json?raw=1).
For more information, see [Validation by JSON Schemas](Installation.md#inventory-validation).

To manage PSS on existing cluster one should configure the **procedure.yaml** file similar the following:

```yaml
pss:
  pod-security: enabled/disabled
  defaults:
    enforce: privileged/baseline/restricted
    enforce-version: latest
    audit: privileged/baseline/restricted
    audit-version: latest
    warn: privileged/baseline/restricted
    warn-version: latest
  exemptions:
    usernames: ["example-user1", "example-user2"]
    runtimeClasses: ["example-class-1", "example-class-2"]
    namespaces: ["kube-system", "example-namespace-1", "example-namespace-2"]
  namespaces:
    - example-namespace-1
    - example-namespace-2:
        enforce: privileged/baseline/restricted
        enforce-version: latest
        audit: privileged/baseline/restricted
        audit-version: latest
        warn: privileged/baseline/restricted
        warn-version: latest
    - example-namespace-3
    - example-namespace-4
  namespaces_defaults:
    enforce: privileged/baseline/restricted
    enforce-version: latest
    audit: privileged/baseline/restricted
    audit-version: latest
    warn: privileged/baseline/restricted
    warn-version: latest
restart-pods: false
```

The following sections are optional: `defaults`, `exemptions`, `namespaces`. The `namespaces` section describes the list of 
namespaces that will be labeled during the maintenance procedure. The `restart-pods` options enforce restart all pods in cluster.
The `namespaces_defaults` option is useful for bulk labels setting. In case of `namespaces_defaults` is set labels in `namespaces` 
section may be omitted. The labels from `namespaces_defaults` will be applied on namespaces list from `namespaces` then any labels 
from particular namespaces will be applied.

**Warnings**:
* Be careful with the `exemptions` section it may cause cluster instability.
* Do not delete `kube-system` namespace from `exemptions` list without strong necessity.
* The PSS labels in namespaces for Kubemarine supported plugins ('nginx-ingress-controller', 'gateway-system', 'local-path-provisioner', 
'kubernetes-dashboard', and 'calico' (calico-apiserver)) are managed automatically.
They are deleted during the procedure in case of using `pod-security: disabled`, and changed accordingly in case `pss.defaults.enforce` is changed.
* Be careful with the `restart-pods: true` options it drains nodes one by one and may cause cluster instability. The best way to 
restart pods in cluster is a manual restart according to particular application. The restart procedure should consider if the 
application is stateless or stateful. Also shouldn't use `restart-pod: true` option if [Pod Disruption Budget](https://kubernetes.io/docs/tasks/run-application/configure-pdb/) is configured.
* Pay attention to the fact that PSS is implicitly enabled by default (that is reflected in 
`kube-apiserver` [Feature Gates](https://kubernetes.io/docs/reference/command-line-tools-reference/feature-gates/) prior to Kubernetes v1.28).
Therefore, all PSS labels on namespaces should be deleted during the maintenance procedure so as not to face unpredictable cluster behavior.

### Manage PSS Tasks Tree

The `manage_pss` procedure executes the following sequence of tasks:

1. manage_pss
2. restart_pods

## Reboot Procedure

This procedure allows you to safely reboot all nodes in one click. By default, all nodes in the cluster are rebooted. Gracefully reboot is performed only if installed Kubernetes cluster is detected on nodes. You can customize the process by specifying additional parameters.

### Reboot Procedure Parameters

The procedure accepts optional positional argument with the path to the procedure inventory file.
You can find description and examples of the accepted parameters in the next sections.

The JSON schema for procedure inventory is available by [URL](/kubemarine/resources/schemas/reboot.json?raw=1).
For more information, see [Validation by JSON Schemas](Installation.md#inventory-validation).

#### graceful_reboot Parameter

The parameter allows you to forcefully specify what type of reboot to perform. Possible values:

* `False` - All cluster nodes are forced to restart at the same time and immediately. This is a quick operation. If you have a cluster installed, this causes it to be temporarily unavailable.
* `True` - All cluster nodes are rebooted, pods drained to other nodes and rebooted one after another, after which the pods are scheduled back to the nodes. This is a very long operation. This procedure should not cause the cluster to be unavailable, but may slow down some applications in the cluster.

Example:

```yaml
graceful_reboot: False
```

#### nodes Parameter

This parameter allows you to specify which nodes should be rebooted. Other nodes are not affected. In this parameter, you must specify a list of node names, as is follows:

```yaml
nodes:
  - name: control-plane-1
  - name: control-plane-2
  - name: control-plane-3
```


## Certificate Renew Procedure

The `cert_renew` procedure allows you to renew some certificates on an existing Kubernetes cluster. 

For Kubernetes, most of the internal certificates could be updated, specifically: 
`apiserver`, `apiserver-etcd-client`, `apiserver-kubelet-client`, `etcd-healthcheck-client`, `etcd-peer`, `etcd-server`,
`admin.conf`, `super-admin.conf`, `controller-manager.conf`, `scheduler.conf`, `front-proxy-client`. 
Certificate used by `kubelet.conf` by default is updated automatically by Kubernetes, 
link to Kubernetes docs regarding `kubelet.conf` rotation: https://kubernetes.io/docs/tasks/tls/certificate-rotation/#understanding-the-certificate-rotation-configuration.

**Note**: Each time you run this procedure, kubelet and all control plane containers are restarted.

**Note**: CA certificates cannot be updated automatically and should be updated manually after 10 years.

**Note**: The `cert_renew` procedure does not renew the `kubelet` server certificate. To avoid this, implement the changes mentioned in the [Kubelet Server Certificate Approval](#kubelet-server-certificate-approval) section.

For nginx-ingress-controller, the config map along with the default certificate is updated with a new certificate and key. The config map update is performed by plugin re-installation.

For Envoy Gateway, the Secret with the default certificate is updated with a new certificate and key. The Secret update is performed by Envoy Gateway chart re-installation.

For Calico, the certificate is updated for the Calico API server.

The `cert_renew` procedure also allows you to monitor Kubernetes internal certificates expiration status.

### Configuring Certificate Renew Procedure

The procedure accepts required positional argument with the path to the procedure inventory file.
You can find description and examples of the accepted parameters in the next sections.

The JSON schema for procedure inventory is available by [URL](/kubemarine/resources/schemas/cert_renew.json?raw=1).
For more information, see [Validation by JSON Schemas](Installation.md#inventory-validation).

#### Configuring Certificate Renew Procedure for Envoy Gateway

To update the certificate and key for `envoy-gateway`, use the following configuration:

```yaml
envoy-gateway:
  cert: |
    -----BEGIN CERTIFICATE-----
    ...(skipped)...
    -----END CERTIFICATE-----
  key: |
    -----BEGIN RSA PRIVATE KEY-----
    ...(skipped)...
    -----END RSA PRIVATE KEY-----
```

#### Configuring Certificate Renew Procedure for nginx-ingress-controller

To update the certificate and key for `nginx-ingress-controller`, use the following configuration:

```yaml
nginx-ingress-controller:
  data:
    cert: |
      -----BEGIN CERTIFICATE-----
      ...(skipped)...
      -----END CERTIFICATE-----
    key: |
      -----BEGIN RSA PRIVATE KEY-----
      ...(skipped)...
      -----END RSA PRIVATE KEY-----
```

Similar to the plugin configuration, you can either use the data format or the paths format.
For more information about these formats, refer to the [nginx-ingress-controller](Installation.md#nginx-ingress-controller) section in the _Kubemarine Installation Procedure_.

#### Configuring Certificate Renew Procedure for Calico

To update the certificate and key for `calico` API server, use the following configuration:

```yaml
calico:
  apiserver:
    renew: true
```

**Note**: The certificate update procedure follows the default Calico API server installation procedure.
If you have custom Calico installation steps in the `plugins.calico.installation.procedures` section of the `cluster.yaml`
that in particular renews the certificate in a custom way,
you may want to repeat the corresponding steps using [Plugins Reinstallation](Installation.md#plugins-reinstallation).

#### Configuring Certificate Renew Procedure for Kubernetes Internal Certificates

To update internal Kubernetes certificates you can use the following configuration:
```yaml
kubernetes:
  cert-list:
    - apiserver
    - apiserver-etcd-client
    - apiserver-kubelet-client
    - etcd-healthcheck-client
    - etcd-peer
    - etcd-server
    - admin.conf
    - super-admin.conf
    - controller-manager.conf
    - scheduler.conf
    - front-proxy-client
```
Above list contains all possible certificates for update. You can pick all or some of them, as you need.
Alternatively to specifying the full list, you can use shorter form:
```yaml
kubernetes:
  cert-list:
    - all
```

### Certificate Renew Tasks Tree

The `cert_renew` procedure executes the following sequence of tasks: 
1. kubernetes
2. nginx_ingress_controller
3. envoy_gateway
4. calico
5. certs_overview

## Etcd Member Reunion

The `reunion` procedure allows to remove and add a particular etcd member again. It is useful when only when one etcd member failed and the other `control-plane` services are up and running on that node. Also, it's quite important that the `etcdctl member list` command returns correct result with all members of the cluster, otherwise reunion procedure won't work. The **procedure.yaml** looks the following:

```yaml
corrupted_node: "control-plane-1"
healthy_node: "control-plane-2"
```

**Warning**: Do not run the procedure, if more than one etcd member has issues or other issues could affect the removal and addition of the member.

The `corrupted_node` is a k8s node, where etcd member must be removed and added. The `healthy_node` is one of the k8s nodes, where etcd is up and running properly.

The `reunion` procedure executes only one task:

1. reunion_member

## Etcd Defrag Procedure

The `etcd_defrag` procedure defragments all etcd members, one at a time, regardless of their fragmentation.
It is intended for recovery, in particular when etcd has exceeded its storage quota and raised the `NOSPACE` alarm.
For the automatic defragmentation and the limitations, see the [Etcd Defragmentation](#etcd-defragmentation) section.

The procedure works over SSH only and does not use the Kubernetes API, so it works even if the cluster does not accept writes.
It runs the [etcd-defrag](https://github.com/ahrtr/etcd-defrag) tool once on the first online control-plane node using the `etcdctl etcd-defrag` command.
The tool checks the members health, compacts the etcd history, defragments the members one after another with the leader moved before it is defragmented,
and disarms the `NOSPACE` alarm if the database fits the quota.

The etcd-defrag image and the etcd storage quota are taken from the [etcd-defrag](Installation.md#etcd-defrag) plugin settings,
whether or not the plugin is installed. The `cluster.yaml` is not changed.

After the tool finishes successfully, the procedure checks `etcdctl alarm list`. The tool exits with zero code even if it fails to disarm the alarm,
so if the `NOSPACE` alarm is still active, the procedure fails with the recommendation to clean up the data or to increase the quota.
If `auto_disalarm` is disabled, the procedure only warns about the active alarm.

### Etcd Defrag Procedure Parameters

The procedure accepts optional positional argument with the path to the procedure inventory file.

The JSON schema for procedure inventory is available by [URL](/kubemarine/resources/schemas/etcd_defrag.json?raw=1).
For more information, see [Validation by JSON Schemas](Installation.md#inventory-validation).

The following parameters are supported:

|Parameter|Default|Description|
|---|---|---|
|`command_timeout`|`90s`|Timeout of each etcd-defrag command, such as defragmentation of one member. Increase it if defragmentation fails with `context deadline exceeded`.|
|`compaction`|`true`|Compact the etcd history to the latest revision before defragmentation. This reclaims more space, but the clients watching old revisions have to restart their watches.|
|`auto_disalarm`|`true`|Disarm the `NOSPACE` alarm after defragmentation if the database fits the quota.|
|`dry_run`|`false`|Only report the status of the members, without changing anything.|

Example:

```yaml
command_timeout: 3m
compaction: true
auto_disalarm: true
dry_run: false
```

### Etcd Defrag Procedure Tasks Tree

The `etcd_defrag` procedure executes only one task:

1. defrag

# Procedure Execution

The following sections describe the execution of procedures using CLI. 

## Procedure Execution from CLI

The command line executive for maintenance procedures has the same parameters as the installation executive. For more details, refer to the [Installing Kubernetes Using CLI](Installation.md#installation-of-kubernetes-using-cli) section in _Kubemarine Installation Procedure_.

The following features described in the _Kubemarine Installation Procedure_ are also available for maintenance procedures:

* [Custom Inventory File Location](Installation.md#custom-inventory-file-location)
* [Tasks List Redefinition](Installation.md#tasks-list-redefinition)
* [Ansible Inventory](Installation.md#ansible-inventory)
* [Dump Files](Installation.md#dump-files)

For maintenance procedures, it is mandatory to provide procedure-specific **procedure.yaml** configuration as positional argument, in addition to an ordinary **cluster.yaml** cluster inventory. You can redefine the tasks list for execution/exclusion according to the selected procedure Tasks Tree. For more information, refer to the [Tasks List Redefinition](Installation.md#tasks-list-redefinition) section in _Kubemarine Installation Procedure_.

Also it is possible to get the list of supported options and their meaning by executing the maintenance procedure with `--help` flag.

**Note**: After the maintenance procedure is completed, you can find the updated inventory files in place of the old ones. After each procedure, the old version of **cluster.yaml** is backed up to `dump/cluster.yaml_mm-dd-yyyy-hh:MM:ss`.

An example for running `add_node` procedure without the **cluster.yaml** definition is as follows:

```bash
kubemarine add_node procedure.yaml
```

It is used from the current location.

An example for running `remove_node` procedure with explicit **cluster.yaml** is as follows:

```bash
kubemarine remove_node procedure.yaml --config="${PATH_TO_CONFIG}/cluster.yaml"
``` 

An example for running the `add_node` procedure with overridden tasks is as follows:

```bash
kubemarine add_node procedure.yaml --tasks="deploy" --exclude="deploy.loadbalancer"
```

## Logging

Kubemarine has the ability to customize the output of logs, as well as customize the output to a separate file or graylog.
For more information, refer to the [Configuring Kubemarine Logging](Logging.md) guide.

## Inventory Preservation

The Kubemarine collects information about each `successful` procedure operation with the cluster and stores it on all master nodes under the following path:
```
/etc/kubemarine/procedure/`<timestamp_procedure-name>`/
```
The list of preserved information:
```yaml
cluster.yaml
version
dump/
  cluster.yaml
  cluster_initial.yaml
  procedure.yaml
  cluster_finalized.yaml
  cluster_precompiled.yaml
  procedure_parameters
```

Description of the following files:
* cluster.yaml - Input cluster inventory
* version -  Kubemarine version
* procedure_parameters - List of finished tasks


## Additional Parameters

The Kubernetes cluster has the following additional parameters.

### Grace Period and Drain Timeout

The `remove_node`, `upgrade`, and `migrate_kubemarine` (in some cases) procedures perform pods' draining before next actions. The pods' draining gracefully waits for the pods' migration to other nodes, before killing them. It is possible to modify the time to kill using the `grace_period` parameter in the **procedure.yaml** as follows (time in seconds):

```yaml
grace_period: 180
```

**Note**: To disable the `grace_period` parameter, simply set the value to "0".

Also, these procedures wait for the pods' killing. This waiting time also is configurable with the `drain_timeout` parameter in the **procedure.yaml** as follows (time in seconds):

```yaml
drain_timeout: 260
```

### Images Prepull

For the `add_nodes` and `upgrade` procedures, an images prepull task is available. This task prepulls images on specified nodes, but separates them on subgroups by 20 nodes per group, by default. This is required to avoid high load on the registry server. This value can be modified by setting the `prepull_group_size` parameter in the **procedure.yaml**, for example:

```yaml
prepull_group_size: 100
```

# Additional Procedures

The following Kubemarine procedures are available additionally: 
- `version`      Print current release version
- `do`           Execute shell command on cluster nodes

## Changing Calico Settings
	
Sometimes, during the operation you have to change the parameters of the Calico plugin. To do this, you can use the standard Kubemarine tools.
	
**Warning**: This procedure is performed on all nodes.
	
The parameters are changed using the command, **kubemarine install --config='file' --tasks=deploy.plugins**.
	
Before the installation, you have to change the yaml file responsible for the cluster deployment:
	
```
plugins:
  calico:
    install: true
    version: v3.10.1
	
```

## Etcd Defragmentation

etcd does not return the space of deleted and compacted data to the file system. The free pages stay inside the database file,
so the database size (`dbSize`) only grows, while the space in use (`dbSizeInUse`) may be much smaller.
The difference is the free space (`dbSizeFree`), which can be reclaimed only by defragmentation.

If the database size reaches the etcd storage quota (`quota-backend-bytes`, 2 GiB by default), etcd raises the `NOSPACE` alarm
and rejects all writes with the `mvcc: database space exceeded` error. Kubernetes then cannot create or update any resource.

KubeMarine provides two ways to defragment etcd:

* The [etcd-defrag](Installation.md#etcd-defrag) plugin prevents the problem. It runs a CronJob that defragments all members once a day.
* The [Etcd Defrag Procedure](#etcd-defrag-procedure) recovers etcd that has already exceeded the quota. It defragments all members over SSH.

Both use the [etcd-defrag](https://github.com/ahrtr/etcd-defrag) tool.

**Warning**: Defragmentation of a member blocks reads and writes on it until it finishes. The members are defragmented one at a time,
and the leader is moved to another member before it is defragmented. With a single control-plane node, the Kubernetes API server pauses
for the duration of defragmentation, and the cluster is effectively read-only. With the default schedule of the plugin, this happens every day at midnight UTC.

**Warning**: Defragmentation writes a full copy of the database. The disk with the etcd data should have free space of at least twice the quota plus a margin.

### Default Behavior

By default, the CronJob of the plugin runs once a day at midnight UTC (`schedule: "0 0 * * *"`, `timeZone: "UTC"`),
and defragments every member, whatever its fragmentation. The tool does not compact the history.
Compaction is left to the Kubernetes API server, so each run reclaims the space compacted before it.

The history of both successful and failed Jobs is kept for 7 days (`jobsHistoryLimit: 7`, `ttlSecondsAfterFinished: 604800`).

### Changing the Schedule

Midnight UTC may fall into the working hours of the cluster region, or overlap with other nightly jobs.
To run the defragmentation at another time, change `schedule` and `timeZone` in the `cluster.yaml`. For example, to run it at 03:00 Almaty time every day:

```yaml
plugins:
  etcd-defrag:
    install: true
    schedule: "0 3 * * *"
    timeZone: "Asia/Almaty"
```

`schedule` is a standard cron expression, and `timeZone` is an IANA time zone name.
Do not use the `CRON_TZ=` or `TZ=` prefix in `schedule`. Kubernetes does not support it.

If you make the schedule more frequent, increase `jobsHistoryLimit` to keep the same history period.
For example, with an hourly schedule, `jobsHistoryLimit: 168` keeps 7 days of history.
`ttlSecondsAfterFinished` also deletes the Jobs created manually from the CronJob, which are not counted by `jobsHistoryLimit`.

To apply the changes, run the `install` procedure with the `deploy.plugins` task.

### Conditional Defragmentation

To defragment only the members that need it, specify `defragRule`. It is usually combined with a more frequent schedule.
For example, the following rule with a 30-minute schedule defragments a member only when enough space can be reclaimed:

```yaml
plugins:
  etcd-defrag:
    install: true
    schedule: "*/30 * * * *"
    jobsHistoryLimit: 336
    defragRule: "(dbSizeFree/dbSize*100 >= 45 && dbSize >= 100*1024*1024) || (dbQuotaUsage >= 0.7 && dbSizeFree/dbQuota*100 >= 10) || (dbQuotaUsage >= 0.9 && dbSizeFree/dbQuota*100 >= 5)"
```

The rule matches if any of the following clauses matches:

1. `dbSizeFree/dbSize*100 >= 45 && dbSize >= 100*1024*1024`: at least 45% of the database is free, and the database is at least 100 MiB.
   This is routine reclaim of fragmented space. Small databases are skipped, because defragmenting them gains little.
2. `dbQuotaUsage >= 0.7 && dbSizeFree/dbQuota*100 >= 10`: the database uses at least 70% of the quota, and at least 10% of the quota can be reclaimed.
   This keeps the database below 70% of the quota.
3. `dbQuotaUsage >= 0.9 && dbSizeFree/dbQuota*100 >= 5`: the database uses at least 90% of the quota, and at least 5% of the quota can be reclaimed.
   This is the last chance before the `NOSPACE` alarm.

Here `dbQuotaUsage` is `dbSize/dbQuota`. The thresholds are fractions of the database size or of the quota, so the rule behaves the same way for larger quotas.

The following examples of this rule are for the default 2 GiB quota:

|dbSize|dbSizeFree|Quota usage|Result|
|---|---|---|---|
|50 MiB|30 MiB (60%)|2.4%|Not defragmented: the database is smaller than 100 MiB.|
|400 MiB|200 MiB (50%)|19.5%|Defragmented by clause 1.|
|1.5 GiB|250 MiB|75%|Defragmented by clause 2: 12.2% of the quota can be reclaimed.|
|1.9 GiB|120 MiB|95%|Defragmented by clause 3: 5.9% of the quota can be reclaimed.|
|1.9 GiB|50 MiB|95%|Not defragmented: the space is in use by real data, and defragmentation does not help.|

To see the current values for the members, run the following command on a control-plane node:

```bash
sudo etcdctl endpoint status --cluster -w table
```

### Prevention

To enable the automatic defragmentation, set `plugins.etcd-defrag.install: true` in the `cluster.yaml`, and run the `install` procedure with the `deploy.plugins` task.
For the plugin parameters, see the [etcd-defrag](Installation.md#etcd-defrag) plugin.

Before enabling the plugin, it is recommended to check the current state of the members using the [Etcd Defrag Procedure](#etcd-defrag-procedure) with `dry_run: true`.

### Custom Defragmentation Automation

If the cluster has custom or legacy defragmentation automation, for example, scheduled scripts that call `etcdctl defrag`, disable it before enabling the plugin.
Otherwise, both may defragment the members at the same time.
For recovery, use the [Etcd Defrag Procedure](#etcd-defrag-procedure) instead of custom scripts.

### Recovery

If etcd has raised the `NOSPACE` alarm, run the [Etcd Defrag Procedure](#etcd-defrag-procedure).
The CronJob of the plugin cannot help at this point, because Kubernetes cannot create its Jobs and pods.
By default, the procedure compacts the history, defragments all members, and disarms the alarm.

If the procedure cannot be used, run the same tool manually as root on any control-plane node:

```bash
ETCD_DEFRAG_IMAGE=ghcr.io/ahrtr/etcd-defrag:<version> etcdctl etcd-defrag --cluster \
  --etcd-storage-quota-bytes=<quota> --compaction=true --auto-disalarm=true --command-timeout=90s
```

Where:
* `<version>` is the etcd-defrag version from the [Supported Versions](Installation.md#supported-versions) table for the cluster Kubernetes version.
  In air-gapped environments, use the image from the private registry.
* `<quota>` is the etcd storage quota in bytes, that is, `quota-backend-bytes` of etcd, or `2147483648` if it is not set.

**Note**: The tool exits with zero code even if it fails to disarm the alarm. After the manual run, check the alarms, and disarm them if necessary:

```bash
sudo etcdctl alarm list
sudo etcdctl alarm disarm
```

### Verification and Failures

To check the automatic defragmentation runs, use the following commands:

```bash
kubectl -n etcd-defrag get cronjob,jobs
kubectl -n etcd-defrag logs job/<job-name>
```

The logs contain the status of every member before and after the run, and the members that were defragmented.
To start a run immediately, create a Job from the CronJob:

```bash
kubectl -n etcd-defrag create job --from=cronjob/etcd-defrag etcd-defrag-manual
```

A failed Job is not retried until the next schedule. If defragmentation of a member fails, the remaining members are not defragmented in this run.

If defragmentation fails with `context deadline exceeded` (`DeadlineExceeded`), the member did not finish defragmentation within the command timeout.
The defragmentation time grows with the database size and depends on the disk performance.
Increase `plugins.etcd-defrag.commandTimeout` for the plugin, or `command_timeout` for the procedure, for example, to `3m` for large databases or slow disks.

### Known Limitations

* The plugin cannot help after the `NOSPACE` alarm is raised, because Kubernetes cannot create pods. Use the [Recovery](#recovery) steps.
* Defragmentation reclaims only free space. If the space is used by real data, neither the plugin nor the procedure can reclaim enough space.
  In this case, clean up unnecessary data, for example, a large number of Events or Secrets, or increase the quota.
* The quota is detected from `quota-backend-bytes` in `services.kubeadm.etcd.local.extraArgs`.
  If the quota is changed in another way, for example, with `kubeadm_patches`, specify `plugins.etcd-defrag.storageQuotaBytes` explicitly.
* The schedule is not aligned with the etcd and API server compaction. Each run reclaims the space that was compacted before it.
  With the default daily schedule, growth that fills the quota within one day, such as an event storm, is not prevented.
  Cover it by alerting and use the [Recovery](#recovery) steps, or use a more frequent schedule with [Conditional Defragmentation](#conditional-defragmentation).

### Air-gapped Environments

Mirror the `ahrtr/etcd-defrag` image of the version from the [Supported Versions](Installation.md#supported-versions) table to the private registry,
even if the plugin is not installed, because the image is also used by the [Etcd Defrag Procedure](#etcd-defrag-procedure).
The image is pulled from `plugin_defaults.installation.registry` or `plugins.etcd-defrag.installation.registry`.

## Changing Cluster CIDR

There might be a situation when you have to change the pod network used in a cluster. The default `podSubnet` (`10.128.0.0/14` for IPv4 and `fd02::/48` for IPv6) may be inappropriate for some reason.

**Note**: Before proceeding, choose networks for `podSubnet` and `serviceSubnet` carefully, especially in case of IPv6 environments.
For example, it is not recommended to use networks from deprecated Site-Local scoped address prefix (fec0::/10). It is better to use the Unique Local Unicast range (fc00::/7).

If you are going to deploy a cluster from scratch, you can set custom `podSubnet` in the cluster.yaml:
```yaml
services:
  kubeadm:
    networking:
      podSubnet: '<NEW_NETWORK>'
```

If an existing cluster has to be updated with a new `podSubnet`, the following steps should be considered:

1. Check that any network security policies are disabled or new podSubnet is whitelisted. This is especially important for OpenStack environments.

2. Create an _ippool_ for new podSubnet:
```console
# cat <<EOF | calicoctl apply -f -
apiVersion: projectcalico.org/v3
kind: IPPool
metadata:
  name: new-ipv4-pool
spec:
  cidr: 10.228.0.0/14
  ipipMode: CrossSubnet
  natOutgoing: true
EOF
```

**Note**: The pod subnet mask size for a node cannot be greater than 16, more than the cluster mask size. This is especially important for IPv6 networks. The default `node-cidr-mask-size` for IPv6 is `64`. Therefore, you should use a cluster network mask not shorter than 48 or change the `node-cidr-mask-size` value respectively.

3. Disable the old _ippool_:
```console
# calicoctl get ippool -o yaml > ./ippools.yaml
# vi ippools.yaml
...
- apiVersion: projectcalico.org/v3
  kind: IPPool
  metadata:
    name: <OLD_IPPOOL_NAME>
  spec:
    disabled: true
...
# calicoctl apply -f ./ippools.yaml
```

4. Change the `podCIDR` parameter for all nodes:
```console
# export NODENAME=<NODENAME>
# kubectl get node ${NODENAME} -o yaml > ${NODENAME}.yaml
# sed -i "s~OLD_NODENET~NEW_NODENET~" ${NODENAME}.yaml
# kubectl delete node ${NODENAME} && kubectl create -f ${NODENAME}.yaml
``` 

5. Change `cluster-cidr` in kube-controller-manager manifest at all the master nodes:
```console
# vi /etc/kubernetes/manifests/kube-controller-manager.yaml
...
    - --cluster-cidr=10.228.0.0/14
...
```
After changing the manifest, the kube-controller-manager pod restarts automatically. Check that it has restarted successfully.

6. Edit the `calico-config` configmap, remove the old ippool name, and change the ip range:
```console
# kubectl -n kube-system edit cm calico-config
...
          "ipam": {"assign_ipv4": "true", "ipv4_pools": ["10.228.0.0/14"], "type": "calico-ipam"},
...
```

7. Edit the `calico-node` daemonset, and change the ip range:
```console
# kubectl -n kube-system edit ds calico-node
...
        - name: CALICO_IPV4POOL_CIDR
          value: 10.228.0.0/14
```
Check whether all `calico-node` pods have restarted successfully.

8. Change `clusterCIDR` in the `kube-proxy` configmap and restart kube-proxy:
```console
# kubectl -n kube-system edit cm kube-proxy
...
    clusterCIDR: 10.228.0.0/14
...
# kubectl -n kube-system rollout restart ds kube-proxy
```

9. Delete pods with ip addresses from the old ippool and check that they have restarted with addresses from the new pool successfully.

10. Update the `kubeadm-config` configmap with a new cluster network:
```console
# kubectl -n kube-system edit cm kubeadm-config
data:
  ClusterConfiguration: |
    ...
    networking:
      podSubnet: 10.228.0.0/14
```

11. Check that everything works properly and remove the old ippool if necessary.

# Common Practice

The common practice information is given below.

## Security Hardening Guide

For more information, refer to the [Security Hardening Guide](/docs/internal/Hardening.md).

## Worker Nodes Should be Managed by Kubelet

You should not run any containers on worker nodes that are not managed by `kubelet` to avoid breaking the `kube-scheduler` precision.
