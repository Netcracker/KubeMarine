# Tasks

## 1. Upstream tool validation

- [x] 1.1 On a test cluster with etcd 3.6, run the candidate etcd-defrag image (v0.18.0 or later) by hand with `ctr run --net-host --rm --user 0 ... <image> <id> etcd-defrag <args>`. Confirm that the explicit `etcd-defrag` first argument starts the tool, that `--user 0` is accepted by the containerd on the supported OS images, and that the exit code is non-zero when one member fails with `--continue-on-error=false`. Verify by recording the results and the pinned version in the PR description.

## 2. Compatibility data and sync tooling

- [x] 2.1 Add `etcd-defrag: <pinned>` to every `compatibility_map` entry in `kubernetes_versions.yaml` (Kubernetes 1.34–1.37), and add the matching `etcd-defrag` block with `version` to `compatibility/internal/plugins.yaml`. Verify that `test_sync.py` passes.
- [x] 2.2 Add `etcd-defrag` to the `globals.yaml` `plugins` section with `manifests: []` and a requirements link to the GitHub releases. Add an `etcd-defrag` branch to `Plugins.sync` in `scripts/thirdparties/src/software/plugins.py` that writes only `version`. Verify that `test_sync.py` includes `etcd-defrag` in the expected software and that `sync.py` regenerates `internal/plugins.yaml` without changes.
- [x] 2.3 Add `etcd-defrag: []` to `patches/software_upgrade.yaml` and its etalon copy in the tests. Verify that `test_migrate_kubemarine.py` passes.

## 3. Inventory model and resolution helpers

- [x] 3.1 Add the `definitions/plugins/etcd-defrag.json` schema with the allowed properties from the spec, and reference it from `definitions/plugins.json` and `migrate_kubemarine.json`. Verify with a unit test that an unknown property fails inventory validation.
- [x] 3.2 Add the `plugins.etcd-defrag` defaults to `defaults.yaml`: `install: false`, namespace `etcd-defrag`, `installation.registry: ghcr.io`, priority 3, `image: ahrtr/etcd-defrag:{{ version }}`, schedule `*/30 * * * *`, the default rule, `commandTimeout: 90s`, and resources. The installation procedures are the namespace template and the CronJob template, with no `expect` step because no pods exist at install time. Verify with a unit test of the enriched defaults.
- [x] 3.3 Implement `get_image` and `get_storage_quota_bytes` in `kubemarine/plugins/etcd_defrag.py`, and add the module to the `kubemarine.spec` hidden imports. Verify with unit tests: the default image, a `plugin_defaults` registry, an explicit `installation.registry`, a quota from `extraArgs`, an explicit `storageQuotaBytes`, and the 2 GiB fallback.

## 4. CronJob plugin

- [x] 4.1 Create `templates/plugins/etcd-defrag-namespace.yaml.j2` with privileged PSS labels. Verify with a template rendering unit test.
- [x] 4.2 Create `templates/plugins/etcd-defrag.yaml.j2` with the CronJob: schedule, `Forbid`, history limits of 48, `ttlSecondsAfterFinished: 86400`, `backoffLimit: 0`, `restartPolicy: Never`, `hostNetwork`, `runAsUser: 0`, control-plane affinity and toleration, the read-only pki hostPath, `automountServiceAccountToken: false`, resources, and container `args` that start with the `etcd-defrag` binary followed by the tool flags from the spec, with the rule, timeout, quota, and image coming from the inventory and helpers. Verify with `test/unit/plugins/test_etcd_defrag.py`: rendering with defaults and with overrides of every configurable property, a check that the flags match the spec, and a check that the first `args` item is `etcd-defrag`.
- [x] 4.3 Install the plugin on a test cluster and run `kubectl create job --from=cronjob/...`. Verify that the pod runs on a control-plane node and logs a status for every member, and that it defragments no member when the rule doesn't match. Then lower the thresholds temporarily and verify that members are defragmented one at a time.
- [x] 4.4 Document `plugins.etcd-defrag` in `docs/public/Installation.md` (the predefined plugins list, parameters, defaults, quota detection note, and air-gap note), add the image row to the supported-versions image tables, and add an example to `examples/cluster.yaml/full-cluster.yaml`. Verify that the TOC links resolve and that the image versions match the compatibility map.

## 5. etcdctl wrapper keyword

- [x] 5.1 Add the `etcd-defrag` keyword to `resources/scripts/etcdctl.sh` as described in the design: required `ETCD_DEFRAG_IMAGE` with a hint, reused detection and flag injection, pull options taken from the defrag image's registry, `ctr run --user 0` with `etcd-defrag` passed as the first argument before the flags. Verify on a test cluster that `ETCD_DEFRAG_IMAGE=... etcdctl etcd-defrag --cluster --dry-run` works, that the call without the variable exits 1 with the hint, and that `etcdctl member list` and `etcdctl defrag --help` behave as before.
- [x] 5.2 Add the `reinstall_etcdctl_thirdparty` `RegularPatch` (control-plane nodes only) and register it in `kubemarine/patches/__init__.py`. Verify with a `test_migrate_kubemarine.py` case that the patch installs `/usr/bin/etcdctl` on control-plane nodes and doesn't change `plugins.etcd-defrag`.

## 6. etcd_defrag recovery procedure

- [x] 6.1 Add `resources/schemas/etcd_defrag.json` (`command_timeout`, `compaction`, `auto_disalarm`, `dry_run`, no additional properties) and `kubemarine/procedures/etcd_defrag.py` with the single `defrag` task, `optional_config=True`, and `recreate_inventory=False`. Register it in `kubemarine/__main__.py` (maintenance group), in `kubemarine/procedures/__init__.py`, and in the `kubemarine.spec` hidden imports. Verify that `kubemarine etcd_defrag --help` lists the `defrag` task and that `kubemarine selftest` passes.
- [x] 6.2 Implement the `defrag` task: pick an online control-plane node, resolve the image and quota with the helpers, build the command with the defaults from the spec, run it with sudo, and log the output. After a successful non-dry run, check `etcdctl alarm list` for NOSPACE regardless of the tool's exit code semantics for auto-disalarm: fail if `auto_disalarm` is enabled, warn with the `etcdctl alarm disarm` hint if it is disabled. Don't use `etcd.wait_for_health()` or the Kubernetes API. Verify with `test/unit/test_etcd_defrag.py` using the fake shell: the default command line, `dry_run`, overridden parameters, the plugin not installed, a non-zero exit that fails, an exit 0 with `Auto-disalarm failed` in the output and the alarm remaining that fails with the cleanup or resize message, `auto_disalarm: false` with the alarm remaining that warns without failing, and an unknown `procedure.yaml` key that fails validation.
- [x] 6.3 Add `examples/procedure.yaml/full-etcd_defrag.yaml`, and document the "Etcd Defrag Procedure" in `docs/public/Maintenance.md` (parameters, defaults, task tree) and in the `README.md` procedure list. Verify that the TOC links resolve and that the example passes schema validation.
- [x] 6.4 On a test cluster, fill etcd until a NOSPACE alarm is raised (for example, with a temporarily lowered `quota-backend-bytes`), then run `kubemarine etcd_defrag`. Verify that the alarm is cleared and that `kubectl create` succeeds afterwards. Also verify that a `dry_run: true` run changes nothing.

## 7. Maintenance and Troubleshooting documentation

- [x] 7.1 Write the "Etcd Defragmentation" section in `docs/public/Maintenance.md`, covering:
  - Decision criteria: the three clauses, their rationale, and a table of example cases matching the spec scenarios.
  - Prevention: enabling the plugin, the single control-plane warning (the API server pauses and the cluster is effectively read-only), and the disk headroom requirement (at least twice the quota plus a margin).
  - Legacy automation: disable custom automation before enabling the plugin, and use the KubeMarine path for recovery.
  - Recovery: the procedure, with the raw wrapper invocation as the fallback.
  - Verification and failures: checking a run, `DeadlineExceeded`, sizing `--command-timeout`, and the fact that the tool exits 0 even when auto-disalarm fails, so after the raw wrapper fallback the operator must check `etcdctl alarm list` and disarm by hand if needed.
  - Known limitations: the hard limit and the NOSPACE alarm, real data, quota detection through `kubeadm_patches`, and schedule vs. compaction.
  - Air-gap mirroring.

  Verify that the public docs contain no internal ticket IDs, internal URLs, or internal automation product names.
- [x] 7.2 Rewrite "Etcdctl Compaction and Defragmentation" and "Etcdctl Defrag Return Context Deadline Exceeded" in `docs/public/Troubleshooting.md` to keep the description and stack trace and link to the Maintenance section, removing the multi-endpoint `etcdctl defrag` example. Verify that the links resolve.

## 8. Integration verification

- [x] 8.1 Run the full unit test suite (`python -m pytest test/unit`) and the linters used in CI. Verify that there are no regressions.
- [x] 8.2 On a test cluster, run `ETCD_DEFRAG_IMAGE=<image> etcdctl etcd-defrag --cluster --dry-run --defrag-rule='<default rule>'` and check that its decisions match what the rule predicts from `etcdctl endpoint status`. Verify by recording the output in the PR.

## 9. Daily unconditional schedule

This section replaces the defaults described in 3.2, 4.2, 4.4, and 7.1: the schedule `*/30 * * * *`, the default three-clause `defragRule`, and history limits of 48 with a one-day TTL.

- [ ] 9.1 In `defaults.yaml`, set `schedule: "0 0 * * *"`, remove the default `defragRule`, and add `timeZone: UTC`, `jobsHistoryLimit: 7`, and `ttlSecondsAfterFinished: 604800`. In `definitions/plugins/etcd-defrag.json`, add `timeZone` (string), `jobsHistoryLimit` (integer, minimum 1), and `ttlSecondsAfterFinished` (integer, minimum 0) to the properties and the `propertyNames` enum, and update the `schedule` default and the `defragRule` description. Verify with unit tests of the enriched defaults (no `defragRule`), the new overrides, and an unknown property failing validation.
- [ ] 9.2 In `templates/plugins/etcd-defrag.yaml.j2`, render `--defrag-rule` only when `defragRule` is set, take both history limits from `jobsHistoryLimit` and `ttlSecondsAfterFinished` from the inventory, and set `spec.timeZone` from `timeZone`. Verify in `test/unit/plugins/test_etcd_defrag.py` that the default render has no `--defrag-rule`, has history limits of 7, TTL 604800, schedule `0 0 * * *`, and `timeZone: UTC`, and that every override, including `defragRule` and `timeZone`, is rendered.
- [ ] 9.3 Update the docs. `docs/public/Installation.md`: the plugin parameters and defaults (`schedule`, `timeZone`, `defragRule` as optional, `jobsHistoryLimit`, `ttlSecondsAfterFinished`). `examples/cluster.yaml/full-cluster.yaml`: the new properties. `docs/public/Maintenance.md`: the default behavior (daily at midnight UTC, every member, compaction left to kube-apiserver); how to change `schedule` and `timeZone` and redeploy with `install --tasks deploy.plugins`, with a note not to use `CRON_TZ=` in `schedule`; the job history settings and the advice to raise `jobsHistoryLimit` with a shorter schedule; optional conditional defragmentation with the three-clause rule as an example, its rationale, and the table of example cases; the single control-plane warning naming the daily midnight pause; and the updated "schedule vs. compaction" limitation. Verify that the TOC links resolve and that the public docs contain no internal references.
- [ ] 9.4 On a test cluster, install the plugin without `timeZone` and check that the CronJob has `timeZone: UTC`, then set `timeZone` to another IANA name, redeploy, and check that the CronJob uses it. Run `kubectl create job --from=cronjob/etcd-defrag` and check that every member is defragmented. Then set `defragRule` to a rule that matches no member, redeploy, and check that a manual Job defragments nothing.
- [ ] 9.5 Run the full unit test suite (`python -m pytest test/unit`) and the CI linters. Verify that there are no regressions.
