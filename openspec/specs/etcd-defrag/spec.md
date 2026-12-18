# etcd-defrag Specification

## Purpose

Keeps etcd well below its storage quota by defragmenting it automatically, and gives operators a supported way to recover etcd that has already hit the quota (NOSPACE).

## Requirements

### Requirement: Plugin is opt-in
The system SHALL provide an `etcd-defrag` plugin under `plugins.etcd-defrag` with `install: false` by default, and SHALL deploy it only when `install` is `true`.

#### Scenario: Default inventory
- **WHEN** the inventory does not mention `plugins.etcd-defrag` and the plugins are deployed
- **THEN** no etcd-defrag namespace, CronJob, or other etcd-defrag resources are created

#### Scenario: Plugin enabled
- **WHEN** the inventory sets `plugins.etcd-defrag.install: true` and the plugins are deployed
- **THEN** the namespace and the etcd-defrag CronJob exist in the cluster

### Requirement: Plugin inventory schema
The system SHALL accept only these plugin-specific properties, in addition to the generic plugin properties: `version`, `namespace`, `image`, `schedule`, `timeZone`, `defragRule`, `commandTimeout`, `storageQuotaBytes`, `jobsHistoryLimit`, `ttlSecondsAfterFinished`, `resources`. Unknown properties SHALL fail inventory validation.

#### Scenario: Unknown property
- **WHEN** `plugins.etcd-defrag` contains a property not in the allowed set
- **THEN** inventory validation fails

#### Scenario: Overrides applied
- **WHEN** `schedule`, `timeZone`, `defragRule`, `commandTimeout`, `storageQuotaBytes`, `jobsHistoryLimit`, `ttlSecondsAfterFinished`, `resources`, or `image` is set
- **THEN** the deployed CronJob uses the given values instead of the defaults

### Requirement: Privileged dedicated namespace
The system SHALL deploy the CronJob into a dedicated namespace, `etcd-defrag` by default. The namespace SHALL carry the Pod Security admission labels `enforce`, `audit`, and `warn` set to `privileged`.

#### Scenario: Cluster with restricted default PSS
- **WHEN** the cluster's default Pod Security level is `baseline` or `restricted` and the plugin is installed
- **THEN** the etcd-defrag pods are admitted into the namespace and run

#### Scenario: No pods in kube-system
- **WHEN** the CronJob runs
- **THEN** its Jobs and pods are created in the etcd-defrag namespace, not in `kube-system`

### Requirement: Pod placement and access
The etcd-defrag pod SHALL run on a control-plane node with `hostNetwork`, as user 0, with a toleration for the control-plane taint. It SHALL mount `/etc/kubernetes/pki/etcd` read-only as a hostPath, so certificates renewed on the host are used on the next run without redeploying.

#### Scenario: Pod scheduling
- **WHEN** a Job created by the CronJob starts
- **THEN** its pod is scheduled on a control-plane node and reaches etcd at `https://127.0.0.1:2379`

#### Scenario: Certificates renewed
- **WHEN** etcd certificates are renewed on the hosts after the plugin was installed
- **THEN** the next CronJob run authenticates with the renewed certificates without the plugin being redeployed

### Requirement: Job execution policy
The CronJob SHALL use `concurrencyPolicy: Forbid`. Its pods SHALL use `restartPolicy: Never`, and its Jobs SHALL use `backoffLimit: 0`. The successful and failed job history limits SHALL both be `jobsHistoryLimit` (default `7`), and the Jobs SHALL use `ttlSecondsAfterFinished` from the inventory (default `604800`). The defaults keep about 7 days of history at the default schedule.

#### Scenario: History defaults
- **WHEN** the plugin is enabled without `jobsHistoryLimit` or `ttlSecondsAfterFinished`
- **THEN** the CronJob has `successfulJobsHistoryLimit: 7` and `failedJobsHistoryLimit: 7`, and its Jobs have `ttlSecondsAfterFinished: 604800`

#### Scenario: History overridden
- **WHEN** `jobsHistoryLimit` is set to `24` and `ttlSecondsAfterFinished` to `86400`
- **THEN** both history limits are `24` and the Jobs have `ttlSecondsAfterFinished: 86400`

#### Scenario: Previous run still active
- **WHEN** a scheduled time arrives while a previous etcd-defrag Job is still running
- **THEN** no new Job is started

#### Scenario: Run fails
- **WHEN** an etcd-defrag pod exits with a non-zero code
- **THEN** the Job is marked failed, without restarting the pod or retrying, and the failed Job stays visible

### Requirement: Defragmentation tool flags
The CronJob SHALL run etcd-defrag with `--cluster`, `--endpoints=https://127.0.0.1:2379`, `--compaction=false`, `--continue-on-error=false`, `--move-leader`, `--wait-between-defrags=10s`, `--etcd-storage-quota-bytes=<quota>`, and `--command-timeout=<timeout>`, plus `--defrag-rule=<rule>` only when `defragRule` is set. It SHALL also pass the etcd CA, client certificate, and key from the mounted directory. The container `args` SHALL start with the `etcd-defrag` binary, followed by these flags.

#### Scenario: Pod starts the tool
- **WHEN** a Job created by the CronJob starts its pod
- **THEN** the container runs the `etcd-defrag` binary with the flags, and does not try to execute the first flag as a command

#### Scenario: One member fails
- **WHEN** defragmentation of any member fails during a run
- **THEN** the run stops without defragmenting the remaining members, and the Job fails

#### Scenario: Members are processed one at a time
- **WHEN** a run defragments several members
- **THEN** the members are defragmented one after another, with the leader moved away before it is defragmented, and with a 10-second wait between members

### Requirement: Optional defragmentation rule
`defragRule` SHALL have no default. When it is not set, the CronJob SHALL NOT pass `--defrag-rule`, so every member is defragmented on every run. When it is set, the CronJob SHALL pass it as `--defrag-rule`, and members that do not match SHALL be skipped.

#### Scenario: Unconditional by default
- **WHEN** the plugin is enabled without `defragRule` and the CronJob runs
- **THEN** every etcd member is defragmented, whatever its fragmentation

#### Scenario: Rule set
- **WHEN** `defragRule` is set and the CronJob runs
- **THEN** the tool runs with `--defrag-rule=<rule>`, and only the members matching the rule are defragmented

### Requirement: Default schedule and timeout
The default `schedule` SHALL be `0 0 * * *` (once a day at midnight in `timeZone`, UTC by default), and the default `commandTimeout` SHALL be `90s`. A user-defined `schedule` SHALL be used as is.

#### Scenario: Defaults applied
- **WHEN** the plugin is enabled with no other settings
- **THEN** the CronJob schedule is `0 0 * * *` and the tool runs with `--command-timeout=90s`

#### Scenario: Custom schedule
- **WHEN** `schedule` is set to `30 3 * * 0`
- **THEN** the CronJob schedule is `30 3 * * 0`

### Requirement: Schedule time zone
The CronJob SHALL always set `spec.timeZone` to the value of `timeZone`, which SHALL default to `UTC`. The system SHALL NOT detect the time zone of the nodes.

#### Scenario: Default time zone
- **WHEN** the plugin is enabled without `timeZone`
- **THEN** the CronJob has `timeZone: UTC`, and with the default schedule it runs at midnight UTC

#### Scenario: Explicit time zone
- **WHEN** `timeZone` is set to `Asia/Tashkent`
- **THEN** the CronJob has `timeZone: Asia/Tashkent`, and with the default schedule it runs at midnight in that time zone

### Requirement: Storage quota resolution
When `storageQuotaBytes` is not set, the system SHALL use the value of `quota-backend-bytes` from `services.kubeadm.etcd.local.extraArgs`. If that is not set either, it SHALL use 2147483648 (2 GiB). The plugin and the `etcd_defrag` procedure SHALL resolve the quota in the same way.

#### Scenario: Quota from etcd extraArgs
- **WHEN** `services.kubeadm.etcd.local.extraArgs` contains `quota-backend-bytes` set to `8589934592` and `storageQuotaBytes` is not set
- **THEN** the CronJob and the procedure pass `--etcd-storage-quota-bytes=8589934592`

#### Scenario: No quota configured
- **WHEN** neither `storageQuotaBytes` nor `quota-backend-bytes` is set
- **THEN** `--etcd-storage-quota-bytes=2147483648` is passed

#### Scenario: Explicit quota wins
- **WHEN** `storageQuotaBytes` is set
- **THEN** that value is passed, regardless of etcd `extraArgs`

### Requirement: Image resolution and versioning
The default image SHALL be `ahrtr/etcd-defrag:<version>`, where `<version>` comes from the compatibility map for the cluster's Kubernetes version. The registry SHALL be `installation.registry` (which also takes `plugin_defaults`), `ghcr.io` by default. The plugin and the procedure SHALL resolve the image the same way, whether or not the plugin is installed.

#### Scenario: Default image
- **WHEN** no registry or image is configured
- **THEN** the image is `ghcr.io/ahrtr/etcd-defrag:<version from the compatibility map>`

#### Scenario: Air-gapped registry
- **WHEN** `plugin_defaults.installation.registry` is set to a private registry
- **THEN** both the CronJob and the procedure use the etcd-defrag image from that registry

#### Scenario: Image version upgrade
- **WHEN** a newer KubeMarine version maps a different etcd-defrag version and `migrate_kubemarine` runs with the plugin upgrade patch on a cluster with the plugin installed
- **THEN** the CronJob is redeployed with the new image version, and a user-redefined `image` requires an explicit redefinition for the upgrade

### Requirement: etcdctl wrapper etcd-defrag keyword
When `/usr/bin/etcdctl` is called with `etcd-defrag` as the first argument, it SHALL run the image from the `ETCD_DEFRAG_IMAGE` variable as user 0, passing the `etcd-defrag` binary as the first argument followed by the remaining arguments. It SHALL use the same certificate, endpoint, mount, and registry pull detection as for etcdctl commands.

#### Scenario: Keyword with image set
- **WHEN** `ETCD_DEFRAG_IMAGE=<image> etcdctl etcd-defrag --cluster --dry-run` is run as root on a control-plane node
- **THEN** the etcd-defrag image is pulled with the configured pull options and run with the detected certificates and endpoints, and the wrapper exits with the tool's exit code

#### Scenario: Image variable missing
- **WHEN** `etcdctl etcd-defrag ...` is run without `ETCD_DEFRAG_IMAGE` set
- **THEN** the wrapper exits with a non-zero code and prints a hint to set `ETCD_DEFRAG_IMAGE`, without running a container

#### Scenario: Regular etcdctl commands unchanged
- **WHEN** the wrapper is called with any first argument other than `etcd-defrag`, including `defrag`
- **THEN** it runs `etcdctl` from the etcd image as before

### Requirement: Recovery procedure works without the Kubernetes API
The system SHALL provide a `kubemarine etcd_defrag` procedure that works over SSH only. It SHALL NOT call the Kubernetes API and SHALL NOT require etcd to be healthy beforehand, so it can run while the NOSPACE alarm is active.

#### Scenario: Recovery under NOSPACE
- **WHEN** etcd has an active NOSPACE alarm and `kubemarine etcd_defrag` is run with default parameters
- **THEN** the procedure compacts, defragments every member one at a time, and disarms the alarm, and the cluster accepts writes again

#### Scenario: Plugin not installed
- **WHEN** `plugins.etcd-defrag.install` is `false` and the procedure runs
- **THEN** it uses the image and quota resolved from the inventory and the compatibility map

### Requirement: Recovery procedure runs the tool once
The procedure SHALL have a single task `defrag`. It SHALL run `etcdctl etcd-defrag --cluster` once on one control-plane node, with the resolved `ETCD_DEFRAG_IMAGE`, `--etcd-storage-quota-bytes`, `--compaction`, `--auto-disalarm`, and `--command-timeout`, plus `--dry-run` if requested. It SHALL NOT pass a defrag rule, so every member is defragmented. It SHALL NOT change the inventory.

#### Scenario: All members defragmented
- **WHEN** the procedure runs without `dry_run`
- **THEN** every etcd member is defragmented, one at a time, whatever its fragmentation

#### Scenario: Task tree
- **WHEN** the procedure help or task list is shown
- **THEN** it contains only the `defrag` task

#### Scenario: Inventory not changed
- **WHEN** the procedure finishes
- **THEN** `cluster.yaml` is not changed

### Requirement: Recovery procedure parameters
`procedure.yaml` SHALL be optional. It SHALL accept only `command_timeout` (default `90s`), `compaction` (default `true`), `auto_disalarm` (default `true`), and `dry_run` (default `false`). Unknown keys SHALL fail validation.

#### Scenario: No procedure.yaml
- **WHEN** the procedure runs without `procedure.yaml`
- **THEN** the tool runs with `--compaction=true --auto-disalarm=true --command-timeout=90s` and without `--dry-run`

#### Scenario: Dry run
- **WHEN** `procedure.yaml` sets `dry_run: true`
- **THEN** the tool runs with `--dry-run`, reports which members would be defragmented, and changes nothing

#### Scenario: Unknown key
- **WHEN** `procedure.yaml` contains a key not in the allowed set
- **THEN** the procedure fails validation before connecting to any node

### Requirement: Recovery procedure failure reporting
The procedure SHALL fail when etcd-defrag exits non-zero. Because etcd-defrag exits 0 even when auto-disalarm fails, the procedure SHALL check the alarm itself after every successful non-dry run. If NOSPACE is still active, it SHALL fail with a message pointing to data cleanup or resizing the quota when `auto_disalarm` is enabled, and only warn when it is disabled.

#### Scenario: Tool fails
- **WHEN** etcd-defrag exits non-zero, for example because of `DeadlineExceeded`
- **THEN** the procedure fails and shows the tool output

#### Scenario: Alarm remains after a successful run
- **WHEN** `auto_disalarm` is enabled, etcd-defrag exits 0 (including when its output contains `Auto-disalarm failed`), and `etcdctl alarm list` still reports NOSPACE
- **THEN** the procedure fails with a message pointing to data cleanup or resizing the quota

#### Scenario: Auto-disalarm disabled
- **WHEN** `procedure.yaml` sets `auto_disalarm: false`, etcd-defrag exits 0, and `etcdctl alarm list` still reports NOSPACE
- **THEN** the procedure does not fail, and logs a warning that the alarm is still active with a hint to run `etcdctl alarm disarm`

### Requirement: Wrapper migration on existing clusters
The system SHALL provide a `migrate_kubemarine` patch that reinstalls the `/usr/bin/etcdctl` thirdparty on control-plane nodes. The patch SHALL NOT enable the `etcd-defrag` plugin.

#### Scenario: Migrating an existing cluster
- **WHEN** `migrate_kubemarine` runs on a cluster installed by an earlier KubeMarine version
- **THEN** `/usr/bin/etcdctl` on every control-plane node supports the `etcd-defrag` keyword, and `plugins.etcd-defrag.install` stays unchanged

### Requirement: Published maintenance procedure
The public documentation SHALL describe etcd defragmentation in one Maintenance section. It SHALL cover the default behavior, enabling the plugin, changing the schedule and time zone, job history settings, optional conditional defragmentation with `defragRule`, disabling legacy automation, recovery, verification, failures, and known limitations, including single-node etcd, disk headroom, and air-gapped mirroring. Troubleshooting SHALL link to it.

#### Scenario: Operator changes the run time using only the docs
- **WHEN** an operator wants the CronJob to run at a different time or in a different time zone
- **THEN** the Maintenance section shows which `schedule` and `timeZone` values to set and how to redeploy the plugin

#### Scenario: Operator recovers from NOSPACE using only the docs
- **WHEN** an operator follows the Maintenance section on a cluster with a NOSPACE alarm
- **THEN** they can run the `etcd_defrag` procedure, or the raw wrapper as the fallback, and verify the result without other runbooks

#### Scenario: No internal references
- **WHEN** the public docs are reviewed
- **THEN** they contain no internal URLs
