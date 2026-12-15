# Design

## Context

See proposal.md for motivation, and the `etcd-defrag` spec for the behavioral contract.

What exists today:
- **etcdctl wrapper.** `/usr/bin/etcdctl` is a KubeMarine thirdparty (`resources/scripts/etcdctl.sh`, group `control-plane`). It reads the etcd pod spec, first from `kubectl` and then from `/etc/kubernetes/manifests/etcd.yaml`. From the spec it derives the cert, key, CA, endpoints (from `--initial-cluster`), image, and mounts. It adds the `--cert`, `--key`, `--cacert`, and `--endpoints` flags unless the user passes them, pulls the etcd image with the options from `/etc/ctr/kubemarine_ctr_flags.conf`, and runs `etcdctl` in it with `ctr run --net-host`.
- **etcd configuration.** etcd runs as a kubeadm static pod. `services.kubeadm.etcd.local.extraArgs` is a list of `{name, value}` items. By default it sets periodic auto-compaction every `1h` and does not set `quota-backend-bytes`.
- **Plugins.** Plugins are declared in `defaults.yaml` and installed by `deploy.plugins`. Template-based resources use the `template:` procedure, as in `dashboard-ingress.yaml.j2` and `envoy-gateway-namespace.yaml.j2`. `plugin_defaults.installation.registry` is copied into each plugin's `installation.registry` during FULL enrichment.
- **Versions and sync.** Plugin versions come from `kubernetes_versions.yaml` and are mirrored into `compatibility/internal/plugins.yaml` by `scripts/thirdparties/sync.py`. Every key of `globals.yaml` `plugins` is mandatory in each `compatibility_map` entry, and `plugins.py` iterates all of them. Helm-chart plugins such as `headlamp` declare `manifests: []` and have special handling in `Plugins.sync`.
- **Procedures.** A procedure is registered in `kubemarine/__main__.py` and `kubemarine/procedures/__init__.py`, and validated by `resources/schemas/<procedure>.json`. It runs as a `flow.TasksAction`. `procedure.yaml` can be optional (`optional_config=True`, as in `reboot`). Creating the cluster object does not call the Kubernetes API.
- **Patches.** `migrate_kubemarine` patches live in `kubemarine/patches/` and are cleared after each release. A `reinstall_etcdctl_thirdparty` patch has been done before (commit `a1531077`), using `install_thirdparty(cluster.nodes[...], '/usr/bin/etcdctl')`.
- **etcd health check.** `etcd.wait_for_health()` requires every member to report healthy. Under NOSPACE, `etcdctl endpoint health` reports unhealthy, so this check would block recovery.

## Goals / Non-Goals

**Goals:**
- One source of truth for the image and the quota, shared by the CronJob and the procedure.
- The recovery path depends only on SSH, the wrapper, and a pullable image.
- Fit the existing plugin, sync, and upgrade tooling with minimal special cases.

**Non-Goals:**
- Re-implementing etcd-defrag logic (health gating, ordering, status reporting, compaction, disarming) in KubeMarine.
- Changing etcd or apiserver compaction settings, or the quota.
- Handling `quota-backend-bytes` set through `kubeadm_patches`. This is a documented limitation, and `storageQuotaBytes` covers it.

## Decisions

### CronJob for prevention, procedure for recovery
The CronJob covers routine reclaim without an operator. The procedure covers NOSPACE, where Kubernetes cannot create Jobs or pods.
- *Rejected, a host-level timer (systemd or cron) on each control-plane node:* nothing guarantees that only one member runs at a time, there is little visibility, and it is not the upstream approach.
- *Rejected, the procedure as the only automation:* it needs an operator to start it.
- *Rejected, docs and sample YAML only:* clusters drift apart, and there is no version or air-gap handling.

### Opt-in plugin, KubeMarine-maintained template
`plugins.etcd-defrag` has `install: false` and priority 3, and installs two templates:
- `templates/plugins/etcd-defrag-namespace.yaml.j2`, with privileged PSS labels, following `envoy-gateway-namespace.yaml.j2`.
- `templates/plugins/etcd-defrag.yaml.j2`, a CronJob only. No ServiceAccount token is needed, so `automountServiceAccountToken: false` is set.

The plugin is opt-in so it can prove itself on SaaS first. In `globals.yaml` it declares `manifests: []` and links its requirements to the GitHub releases. `Plugins.sync` gets an `etcd-defrag` branch that writes only `version`, because the manifest is not downloaded. Future image bumps change `kubernetes_versions.yaml`, then run the sync and add an `etcd-defrag` entry to `software_upgrade.yaml`. The upgrade reapplies the plugin like any other plugin.
- *Rejected, downloading the upstream example manifest:* upstream ships it as documentation, not as a versioned artifact, and it lacks the placement, PSS, and history settings we need.
- *Rejected, a new thirdparty binary:* more to deliver and mirror. The image serves both the CronJob and the recovery path.

### CronJob shape
- **Pod:** `hostNetwork: true`, `dnsPolicy: ClusterFirstWithHostNet`, `securityContext.runAsUser: 0`. It requires `node-role.kubernetes.io/control-plane` through node affinity and tolerates the `node-role.kubernetes.io/control-plane` `NoSchedule` taint. It mounts a read-only hostPath for `/etc/kubernetes/pki/etcd`. The CA, cert, and key paths are taken from `globals.etcd.default_arguments` (`ca.crt`, `server.crt`, `server.key`). The kubeadm etcd server cert also has the client auth usage, and the wrapper already uses it.
- **Job:** `concurrencyPolicy: Forbid`, `restartPolicy: Never`, `backoffLimit: 0`. `successfulJobsHistoryLimit` and `failedJobsHistoryLimit` both come from `jobsHistoryLimit` (default 7), and `ttlSecondsAfterFinished` from the property of the same name (default 604800). That is 7 days of history at the default daily schedule. The count limits apply only to Jobs owned by the CronJob, so the TTL is what cleans up Jobs created by hand with `kubectl create job --from=cronjob/...`. An operator who shortens the schedule should raise `jobsHistoryLimit` to keep the same window. One run at a time, and no automatic retries: a failed defrag is not retried until the next schedule.
- **Time zone:** `spec.timeZone` is always set (see Schedule time zone).
- **Resources:** requests of 50m CPU and 128Mi memory, limits of 200m CPU and 128Mi memory. These can be overridden with `resources`. The tool is a small Go client, and the heavy work happens inside etcd.
- **Namespace:** `etcd-defrag`, so short-lived privileged pods are kept out of `kube-system`.
- **Container args:** the container sets only `args`, and its first item is the `etcd-defrag` binary, followed by the tool flags (see Image invocation).

### Image invocation
The upstream image (`ahrtr/etcd-defrag`, checked at v0.49.0) is distroless, with the binary at `/usr/local/bin/etcd-defrag`. It defines only `CMD ["/usr/local/bin/etcd-defrag"]` and no `ENTRYPOINT`. Any args given to the container therefore replace the binary, and the first flag (`--cluster`) gets executed, which fails with `exec: "--cluster": executable file not found in $PATH`. Both run paths pass the binary as the first argument:
- **CronJob:** `args: [etcd-defrag, --cluster, ...]`. Kubernetes `args` replaces `CMD`, and with no `ENTRYPOINT` the first item becomes the executable.
- **Wrapper:** `ctr run ... <image> <name> etcd-defrag <flags>`. `ctr run` replaces the whole process args regardless of `ENTRYPOINT`.

The binary is found through the image's `PATH`, which distroless sets to include `/usr/local/bin`.
- *Rejected, relying on the image entrypoint:* the image has none, and `ctr run` would not keep one anyway.
- *Rejected, a separate `command:` in the CronJob:* that would put the binary in a different place in each path. One list that starts with the binary works the same way for `ctr run` and for the pod.

### Tool flags
The flags are those in the spec. Their rationale:
- `--defrag-rule` only when `defragRule` is set: without it every member is defragmented (see Unconditional daily run by default).
- `--compaction=false`: kube-apiserver compacts every 5 minutes by default and etcd compacts every 1 hour, so routine runs need no extra compaction. Compacting to the latest revision would also break watchers.
- `--continue-on-error=false`: a failure on one member is reported, not hidden.
- `--move-leader` and `--wait-between-defrags=10s`: limit leader churn and give each member time to catch up.
- `--command-timeout=90s` by default, for both the CronJob and the `etcd_defrag` procedure. 90s is the largest timeout used in existing defragmentation runbooks and automation. One value for both paths avoids having to explain why they differ. Operators can still override it with `commandTimeout` or `command_timeout`.
- The endpoint is `127.0.0.1:2379` with `--cluster`: etcd-defrag discovers the other members' client URLs, which the pod can reach through `hostNetwork`.

### Unconditional daily run by default
The default is one run a day, at `0 0 * * *` in `UTC`, with no `defragRule`, so every member is defragmented on every run. Operators move the run into their own quiet hour with `schedule` and `timeZone`. The behavior is predictable, there are no thresholds to tune, and everything compacted so far is reclaimed once a day. The cost is that every member is blocked once a day, even when there is little to reclaim. One member at a time, with the leader moved first, keeps the cluster available.

`defragRule` stays in the API for operators who want frequent, conditional runs instead. The docs give the former three-clause rule as a worked example: `(dbSizeFree/dbSize*100 >= 45 && dbSize >= 100*1024*1024) || (dbQuotaUsage >= 0.7 && dbSizeFree/dbQuota*100 >= 10) || (dbQuotaUsage >= 0.9 && dbSizeFree/dbQuota*100 >= 5)`. Clause 1 is OpenShift cluster-etcd-operator's fragmentation rule, for routine reclaim. Clause 2 keeps the database below 70% of the quota whenever at least 10% of the quota can be reclaimed. Clause 3 lowers that to 5% above 90% of the quota, as a last chance before NOSPACE. The thresholds are fractions of the database size or the quota, so behavior stays the same for 4 or 8 GiB quotas, and etcd-defrag evaluates every variable as `float64`, so the divisions are safe.
- *Rejected, the three-clause rule with a `*/30 * * * *` schedule as the default (the earlier design):* runs happen at unpredictable times, including peak hours, and the thresholds need explaining and tuning.
- *Rejected, a daily run with the rule:* a member with moderate fragmentation could go unreclaimed for days. Once a day, the cost of an unconditional defrag is acceptable.

### Schedule not tied to compaction
A cron schedule cannot follow the apiserver's 5-minute compaction or etcd's 1-hour periodic compaction, and OpenShift doesn't align with compaction either: its 11-minute loop drifts. Compaction stays with kube-apiserver, so a daily run reclaims whatever has been compacted by then. Growth that reaches the quota within one day isn't prevented. That is a job for alerting and the recovery procedure, or for a shorter `schedule` combined with `defragRule`.

### Schedule time zone
A CronJob without `spec.timeZone` follows kube-controller-manager's local time, which isn't visible to users. The template therefore always sets `spec.timeZone` from the `timeZone` property, which defaults to `UTC`. `spec.timeZone` is GA in every supported Kubernetes version, and the kube-apiserver validates the name against its built-in tzdata on apply, so an invalid `timeZone` fails the plugin deployment with the apiserver's error.
- *Rejected, detecting the time zone of the control-plane nodes over SSH:* it adds SSH calls and fallback rules to plugin deployment, the result depends on node configuration that can differ between nodes, and it makes the run time less predictable. A fixed default with a documented override is simpler.
- *Rejected, a `CRON_TZ=` or `TZ=` prefix in `schedule`:* Kubernetes doesn't support it, and it is rejected together with `spec.timeZone`. The docs point to `timeZone` instead.

### Shared resolution helpers in `kubemarine/plugins/etcd_defrag.py`
- `get_image(inventory)`: returns `installation.registry` + `/` + `plugins.etcd-defrag.image`, or the bare image if there is no registry. The default `image` is `ahrtr/etcd-defrag:{{ plugins["etcd-defrag"].version }}`, and the default `installation.registry` is `ghcr.io`.
- `get_storage_quota_bytes(inventory)`: returns `storageQuotaBytes` if set. Otherwise it returns the last `quota-backend-bytes` value in `services.kubeadm.etcd.local.extraArgs`, otherwise 2147483648.

The template calls these helpers through the Jinja context, or a `python:` step passes them in. The procedure calls them directly. The plugin section is enriched even when `install: false`, so the procedure gets the same values. `image` is already one of the sensitive keys in `verify_image_redefined`.

### Wrapper keyword
In `etcdctl.sh`, the first argument is checked before the existing flow continues. If it is `etcd-defrag`, the script:
1. Shifts the argument and requires `ETCD_DEFRAG_IMAGE`, exiting with code 1 and a hint if it is empty.
2. Runs the existing detection for the pod config, certificates, endpoints, and mounts, and the existing default-flag injection.
3. Takes the registry for the pull options from `ETCD_DEFRAG_IMAGE` instead of `ETCD_IMAGE`.
4. Runs `ctr run --net-host --rm --user 0 ${ETCD_MOUNTS} <image> <name> etcd-defrag "${USER_ARGS[@]}"`, passing the binary as the first argument, as the etcdctl branch already does with `etcdctl`. `ctr run` replaces the whole process args (entrypoint and `CMD`) with the arguments after the container ID. The image also has no `ENTRYPOINT`, only `CMD ["/usr/local/bin/etcd-defrag"]` (see Image invocation).

etcd-defrag accepts the same `--endpoints`, `--cacert`, `--cert`, and `--key` flags, so the injection code is reused unchanged. Other commands, including `etcdctl defrag`, follow the old path byte for byte. The keyword is a word, not a flag, so it doesn't clash with etcdctl's own subcommands.

### Thin `etcd_defrag` procedure
There is one task, `defrag`. It picks the first control-plane node that is online, then:
1. Resolves the image and quota with the helpers above.
2. Runs `ETCD_DEFRAG_IMAGE=<image> etcdctl etcd-defrag --cluster --etcd-storage-quota-bytes=<q> --compaction=<c> --auto-disalarm=<a> --command-timeout=<t> [--dry-run]` with `sudo`, and logs the output.
3. If the tool exits 0 and this is not a dry run, runs `etcdctl alarm list`. If it contains `NOSPACE`, the procedure fails when `auto_disalarm` is enabled, and logs a warning with the `etcdctl alarm disarm` hint when it is disabled.

The `procedure.yaml` defaults are `command_timeout: 90s`, `compaction: true`, `auto_disalarm: true`, and `dry_run: false`. They are validated by `schemas/etcd_defrag.json` and loaded with `optional_config=True`. The action uses `recreate_inventory=False`.
- *Rejected, running KubeMarine health and status checks before and after:* etcd-defrag already does health checks (ignoring NOSPACE), status reporting before and after, ordering, compaction, and disarming. `wait_for_health()` would block recovery under NOSPACE.
- *Rejected, calling the Kubernetes API (for example, creating the Job from the CronJob):* the API rejects writes under NOSPACE.
- The alarm check is the procedure's only signal that disarming failed. etcd-defrag runs auto-disalarm after defragmentation and only logs its failures (`Auto-disalarm failed: ...`, or `Failed to get updated members status for auto-disalarm: ...`), and its exit code is not affected. A member that is still above the quota threshold also leaves the alarm active with exit code 0.
- With `auto_disalarm: false`, an active alarm is the expected outcome, so the procedure only warns. Failing there would make the option unusable under NOSPACE.
- No `--defrag-rule` is passed, so recovery defragments every member. An operator who runs it has already decided that defrag is needed, and under NOSPACE a `defragRule` configured for the CronJob could skip a member that still holds the reclaimable space.
- Defaults: compaction is on in recovery, because reclaiming as much as possible matters more than watch disruption. The timeout is 90s, the same as the CronJob default (see Tool flags).

### Migration patch
`kubemarine/patches/reinstall_etcdctl_thirdparty.py` is a `RegularPatch` that calls `install_thirdparty(cluster.nodes['control-plane'], '/usr/bin/etcdctl')`, following the earlier precedent. It doesn't touch `plugins.etcd-defrag`.

### Documentation
- **`Maintenance.md`:** a new "Etcd Defragmentation" section covering the default behavior, changing `schedule` and `timeZone`, the job history settings, optional conditional defragmentation with the three-clause `defragRule` example and a table of example cases, prevention, legacy automation, recovery, verification, failures, and known limitations. It also gets an "Etcd Defrag Procedure" entry under Provided Procedures, with parameters and the task tree.
- **`Installation.md`:** the plugin reference and image table rows.
- **`Troubleshooting.md`:** the two defrag sections are reduced to their description and stack trace, with a link to Maintenance.

Public docs use generic wording, such as "custom or legacy defragmentation automation", and no internal ticket IDs or URLs.

## Risks / Trade-offs

- [Defragmenting a member blocks its reads and writes. With a single control-plane node, the API server pauses, and with the default schedule that happens every day at midnight UTC] → One member at a time with leader move, and a documented warning for single-node etcd that names the schedule.
- [Every member is defragmented daily, even when little is reclaimable] → The block lasts seconds for typical database sizes. Operators who want to avoid it can set `defragRule`.
- [Midnight UTC can fall into business hours in the cluster's region, or collide with other nightly jobs such as backups] → `schedule` and `timeZone` are configurable and documented.
- [Growth that reaches the quota within one day isn't prevented] → Alerting and the recovery procedure, or a shorter schedule with `defragRule`.
- [Defrag writes a full copy of the database. Without enough free disk space, it fails] → The docs require etcd disk capacity of at least twice the quota plus a margin.
- [Real data near the quota isn't reclaimable, so defragmentation doesn't help] → The docs point to alerting and cleanup. This is out of scope for automation.
- [`quota-backend-bytes` set through `kubeadm_patches` isn't detected] → The documented limitation, with an explicit `storageQuotaBytes` override.
- [The exit code of etcd-defrag with `--continue-on-error=false` when one member fails isn't verified yet] → Verify during implementation (task 1.1).
- [etcd-defrag exits 0 when auto-disalarm fails, so the raw wrapper fallback can look successful with the alarm still active] → The procedure checks `etcdctl alarm list` itself, and the docs tell operators to do the same after the raw wrapper.
- [`ctr run --user 0` may not be accepted by the containerd on every supported OS image] → Verify on supported OS images (task 1.1) before finishing the wrapper.
- [A future image could add an `ENTRYPOINT` or move the binary, and the explicit `etcd-defrag` first argument would then break] → Image bumps go through `software_upgrade.yaml`. The bump must check the image's Dockerfile and run the wrapper and the CronJob once.
- [CronJob pods can't start under NOSPACE] → By design, the procedure is the recovery path.
- [Legacy custom automation and the plugin both defragmenting] → The docs require disabling legacy automation before enabling the plugin.

## Migration Plan

1. `migrate_kubemarine` reinstalls `/usr/bin/etcdctl` on control-plane nodes. No inventory change is needed.
2. Air-gapped clusters mirror `ahrtr/etcd-defrag:<version>`, even with the plugin off.
3. Optional: disable any legacy defrag automation, set `plugins.etcd-defrag.install: true`, and run `install --tasks deploy.plugins`. Check first with `kubemarine etcd_defrag` and `dry_run: true`.

Rollback: set `install: false` and delete the `etcd-defrag` namespace. The wrapper keyword is additive and needs no rollback.
