# Proposal

## Why

KubeMarine has no standard or automated way to defragment etcd (ticket CPCAP-17123). Operators follow the reactive Troubleshooting sections by hand, so fragmentation builds up until it hits the quota and causes `mvcc: database space exceeded` (SAASSUP-7948), leader instability (PSUPCLCAP-4663), or failed manual runs with `DeadlineExceeded` (PADE-3485). SaaS clusters run custom PADE/MiQ automation instead of a product-supported procedure.

## What Changes

- **Prevention:** add a new opt-in built-in plugin `etcd-defrag` (`install: false` by default). It deploys a CronJob that runs the upstream [`ghcr.io/ahrtr/etcd-defrag`](https://github.com/ahrtr/etcd-defrag) image on control-plane nodes in the dedicated privileged namespace `etcd-defrag`. By default the CronJob runs once a day at midnight UTC and defragments every member unconditionally, one at a time. The schedule and time zone can be changed, and an optional `defragRule` restricts runs to members that match it; both are documented. Compaction is off and stays with kube-apiserver, `--continue-on-error=false` is set, the leader is moved before it is defragmented, and the quota is taken from etcd `quota-backend-bytes` (2 GiB if not set). Concurrency is forbidden, there are no retries, and job history is kept for 7 days by default (configurable).
- **New inventory section** `plugins.etcd-defrag`: `version`, `namespace`, `image`, `schedule`, `timeZone`, `defragRule`, `commandTimeout`, `storageQuotaBytes`, `jobsHistoryLimit`, `ttlSecondsAfterFinished`, `resources`, plus the generic plugin properties. It is validated by a JSON schema.
- **KubeMarine-maintained manifest template** `templates/plugins/etcd-defrag.yaml.j2`. Only the image version is tracked, through `kubernetes_versions.yaml` and `compatibility/internal/plugins.yaml`. The thirdparty sync tooling (`plugins.py`, `globals.yaml`) learns about the plugin. Future image bumps go through `software_upgrade.yaml`.
- **Recovery, `etcdctl` wrapper:** `/usr/bin/etcdctl` (`resources/scripts/etcdctl.sh`) gets a new keyword `etcdctl etcd-defrag ...`. It runs the etcd-defrag image from the required `ETCD_DEFRAG_IMAGE` variable with `--user 0`, passing the `etcd-defrag` binary explicitly as the first argument. It reuses the existing detection of certificates, endpoints, mounts, and registry pull options. Plain `etcdctl` commands, including `etcdctl defrag`, are unchanged.
- **Recovery, new procedure** `kubemarine etcd_defrag`: a thin SSH-only wrapper with no Kubernetes API calls, so it works under NOSPACE. It resolves the image (with the registry) and the quota from the inventory, whether or not the plugin is installed. It runs the wrapper keyword once on one control-plane node with compaction and auto-disarm on by default. If the run succeeds but a NOSPACE alarm is still active, it fails with guidance. Optional `procedure.yaml` keys: `command_timeout`, `compaction`, `auto_disalarm`, `dry_run`. `command_timeout` defaults to 90s, the same as the plugin's `commandTimeout`. The inventory is not changed.
- **Migration:** a `migrate_kubemarine` patch reinstalls the `/usr/bin/etcdctl` thirdparty on existing clusters. The plugin is not enabled automatically.
- **Docs:** a new "Etcd Defragmentation" section in `Maintenance.md` (default behavior, changing the schedule and time zone, job history, optional conditional defragmentation, prevention, legacy automation, recovery, verification and failures, known limitations, single-node and air-gap notes), plus the `etcd_defrag` procedure reference. `Installation.md` gets the plugin reference and image table rows. The two defrag sections in `Troubleshooting.md` are rewritten to link to Maintenance, which also removes the misleading multi-endpoint `etcdctl defrag` example. Public docs use generic wording, with no internal tickets or links.

Not breaking: the plugin is opt-in, and the wrapper only adds a keyword.

## Capabilities

### New Capabilities
- `etcd-defrag`: Built-in etcd defragmentation. This covers the opt-in `etcd-defrag` CronJob plugin (schedule and time zone, optional rule, job history, placement, quota, versioning), the `etcdctl etcd-defrag` wrapper keyword, the `etcd_defrag` recovery procedure, and migration of the wrapper on existing clusters.

### Modified Capabilities
<!-- None: existing specs (headlamp-plugin, paas-check) are not affected. -->

## Impact

- **Code**: new `kubemarine/plugins/etcd_defrag.py` (image and quota resolution shared by the plugin and the procedure), new `kubemarine/procedures/etcd_defrag.py`, new patch under `kubemarine/patches/`. Changes to `kubemarine/__main__.py`, `kubemarine/procedures/__init__.py` (if needed), `kubemarine.spec` hidden imports, and `scripts/thirdparties/src/software/plugins.py`.
- **Resources**: `resources/scripts/etcdctl.sh`; new `templates/plugins/etcd-defrag.yaml.j2`; `defaults.yaml`, `globals.yaml`, `compatibility/kubernetes_versions.yaml`, `compatibility/internal/plugins.yaml`, `patches/software_upgrade.yaml`. JSON schemas: new `definitions/plugins/etcd-defrag.json`, `definitions/plugins.json`, `migrate_kubemarine.json`, and new `etcd_defrag.json` for `procedure.yaml`.
- **Docs**: `docs/public/Maintenance.md`, `docs/public/Installation.md`, `docs/public/Troubleshooting.md`, `README.md` procedure list, `examples/cluster.yaml/full-cluster.yaml`, `examples/procedure.yaml/`.
- **Tests**: new `test/unit/plugins/test_etcd_defrag.py` and `test/unit/test_etcd_defrag.py`, `test/unit/test_migrate_kubemarine.py`, `test/unit/tools/thirdparties/test_sync.py`.
- **Artifacts**: new image `ghcr.io/ahrtr/etcd-defrag:<pinned>` (v0.18.0 or later). Air-gapped clusters must mirror it even when the plugin is off, so the recovery path works.
- **Out of scope**: enabling the plugin by default or outside SaaS, a `check_paas` test for CronJob runs, alerting, compaction tuning or quota resizing, and changes to PADE/MiQ beyond the documented "disable before enabling" step.
