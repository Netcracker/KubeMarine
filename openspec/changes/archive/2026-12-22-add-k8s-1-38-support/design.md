# Design

## Context

See proposal.md (Why) for motivation and `specs/kubernetes-version-support/spec.md` for the required behavior.

Current state on branch `feature/k8s-1.38`, which is based on `main` after v1.37 support was merged in [#830](https://github.com/Netcracker/KubeMarine/pull/830), commit `c6d5213e`:

- `compatibility_map` in `kubemarine/resources/configurations/compatibility/kubernetes_versions.yaml` lists `v1.34.1`, `v1.34.2`, `v1.35.0`, `v1.36.0` and `v1.37.0`. The file marks this section as manually maintained; everything derived from it is produced by `scripts/thirdparties/sync.py`.
- The default `services.kubeadm.kubernetesVersion` in `defaults.yaml` is `v1.34.2`. `Synchronization.validate()` in `scripts/thirdparties/src/run.py` refuses to run when the default is missing from the compatibility map. So the default has to move to `v1.37.0` before or together with removing v1.34, otherwise sync.py fails.
- sync.py also:
  - resolves thirdparty SHA1s, packages and Kubernetes images over the network;
  - downloads Calico manifests into `kubemarine/plugins/yaml/` (`calico-<v>-original.yaml` and `calico-apiserver-<v>-original.yaml`);
  - reads the vendored cinder chart from `kubemarine/plugins/charts/openstack-cinder-csi-<v>/` to get image tags. The chart is not downloaded, so it has to exist before sync runs;
  - updates `kubemarine/patches/software_upgrade.yaml`, which with the current entries stays empty;
  - runs a fake enrichment of every version.
- CI (`.github/workflows/integration_tests.yaml`) re-runs `sync.py --refresh-manifests` and fails if anything changes. Hand edits to generated files are caught there.
- Version gates in code after v1.34 is dropped:
  - The `upgrade.py` block that renames `experimental-watch-progress-notify-interval` to `watch-progress-notify-interval` only runs when upgrading from below v1.34 to v1.34 or later. Every supported starting version is now v1.35 or later, so it never runs.
  - `components.control_plane_kubelet_local_mode()` (v1.32 ≤ v < v1.36), the v1.36 feature-gates reset in `upgrade.py`, and `fix_flag_kubelet`'s `< v1.36` check still cover v1.35 and stay as they are.
- Kubernetes v1.38 upstream changes reviewed in CHANGELOG-1.38, "Urgent Upgrade Notes":
  - No kubeadm config API change; `v1beta4` remains.
  - The `PodSchedulingReadiness` and `SeparateTaintEvictionController` feature gates were removed, and `DRADeviceTaints`/`DRADeviceTaintRules` were locked to enabled. KubeMarine does not set any of these gates.
  - The kubelet env-file and user-namespace subuid changes do not affect KubeMarine-managed configuration.

## Goals / Non-Goals

**Goals:**
- All generated compatibility data comes from one sync.py run that can be reproduced, and re-running it leaves nothing to commit.
- Keep the code diff minimal. Only add v1.38-specific logic if fake enrichment or unit tests show it is needed.

**Non-Goals:**
- Refactoring the version-gate helpers, such as collapsing `kubernetes_minor_release_at_least("v1.27")`-style checks that are now always true. That cleanup is unrelated to v1.38 and is left for a separate change. The exception is the v1.34 etcd rename block, which belongs to the version being removed.
- Testing on a real environment. That is done manually by the team after implementation.

## Decisions

1. **The only manual edits to compatibility data are the `compatibility_map` entries in `kubernetes_versions.yaml`.** Add a `v1.38.0` entry and delete `v1.34.1` and `v1.34.2`, then run sync.py. It rewrites the `kubernetes_versions:` section, removing `v1.34` and adding `v1.38: supported: true`, along with the internal maps, manifests and upgrade config. The manual edit is unavoidable because sync.py has no "add version" flag; the compatibility map is its input, and the 1.36 and 1.37 changes followed the same pattern. *Alternative considered:* editing the internal maps by hand, which CI rejects and the user asked us not to do.

2. **Change the default in the same step as removing v1.34.** Set `defaults.yaml` `kubernetesVersion: v1.37.0` before running sync.py, so `validate()` passes. v1.37.0 rather than v1.38.0 because the user asked for it, and because the project keeps the default one minor behind the newest.

3. **v1.38.0 plugin versions, as chosen with the user. They apply to the v1.38.0 entry only; v1.35.0–v1.37.0 entries are not touched:**
   - crictl v1.38.0, which matches the Kubernetes minor.
   - openstack-cinder-csi 2.37.1. This follows the pairing seen in 1.36 → 2.35 and 1.37 → 2.36; there is no 2.38 release.
   - csi-snapshot-controller 8.7.1, the latest upstream release.
   - calico stays at v3.32.2, the same as v1.37.0, because Calico 3.33 has not been tested on Kubernetes 1.38.
   - Everything else copies the v1.37.0 entry.

   *Alternatives considered:* calico v3.33.1, rejected because it is untested on 1.38; bumping csi-snapshot-controller for older Kubernetes versions too, rejected to keep existing clusters' mappings unchanged.

4. **Vendor the cinder chart from upstream unchanged.** Copy `openstack-cinder-csi-2.37.1` from the `kubernetes/cloud-provider-openstack` chart release into `kubemarine/plugins/charts/openstack-cinder-csi-2.37.1/` before running sync.py. The 2.36.2 directory is an unmodified upstream chart; `custom_storageclass.yaml` is part of upstream. Keep the 2.35.0 and 2.36.2 directories, because v1.35, v1.36 and v1.37 still use them.

5. **Keep the plugin assets that only v1.34 used.** The Calico v3.30.3 manifests, used only by v1.34.1, stay in `kubemarine/plugins/yaml/`, and the `v3.30.3` apiserver workaround in `calico.py` stays too. This follows the repository convention: manifests back to v3.22.2 and old cinder charts are kept even though no supported version uses them. sync.py removes the v1.34 entries from the generated compatibility maps itself. *Alternative considered:* deleting them, which is unrelated cleanup and would diverge from how the 1.36 and 1.37 changes were done.

6. **Build the csi-snapshot-controller 8.7.1 chart from the KubeMarine 8.5.0 chart.** Upstream external-snapshotter publishes no Helm chart. `kubemarine/plugins/charts/csi-snapshot-controller-8.5.0/` is KubeMarine's own chart: `Chart.yaml`, `values.yaml` (image `registry.k8s.io/sig-storage/snapshot-controller`, tag defaulting to `appVersion`), and templates for the deployment, service account and `crds.yaml`, which holds the upstream VolumeSnapshot, VolumeSnapshotClass and VolumeSnapshotContent CRDs. Copy it to `csi-snapshot-controller-8.7.1/`, set `version: 8.7.1` and `appVersion: v8.7.1`, and replace `crds.yaml` with the CRDs from upstream tag `v8.7.1` (`client/config/crd/`). Compare the deployment arguments and RBAC with upstream `deploy/kubernetes/snapshot-controller/` at v8.7.1 and carry over any required changes. Keep the 8.5.0 chart, because v1.35–v1.37 still use it.
   - The 8.7.1 chart sets `controller.args.feature-gates: CSIVolumeGroupSnapshot=false` in `values.yaml`, which renders as `--feature-gates=CSIVolumeGroupSnapshot=false`. The chart does not ship the VolumeGroupSnapshot, VolumeGroupSnapshotClass or VolumeGroupSnapshotContent CRDs, and group snapshots were not requested. Shipping them would add CRDs and an upgrade surface that KubeMarine would have to maintain. The 8.5.0 chart is not changed.
   - sync.py only records the plugin version for csi-snapshot-controller and never reads this chart. So a missing or wrong chart is not caught by sync.py; `helm template` during chart creation and manual installation are what check it.
   - `plugins/csi_snapshot_controller.py` builds the chart path from the version and overrides only `controller.image.repository`, so it needs no code change as long as the new chart keeps the same values layout.
   - *Alternative considered:* changing the 8.5.0 chart in place. Rejected because v1.35–v1.37 clusters must keep deploying 8.5.0.

7. **Remove the dead v1.34 etcd rename block in `upgrade.py`.** Its condition (initial version below v1.34) can no longer be true, and it is tied to the dropped version.

8. **Update existing tests by shifting hard-coded versions one minor forward**, as the 1.36 and 1.37 commits did. Do not add new test modules or enrichment suites for v1.38. Any `v1.34.x` used as a "before" version becomes `v1.35.0`. Upgrade chains such as `v1.34.1 → v1.34.2 → v1.35.0` need care: v1.35, v1.36, v1.37 and v1.38 each have a single patch, so there is no longer a supported same-minor patch upgrade. Tests that need such a pair must be rewritten to a cross-minor path or use a temporarily patched compatibility map, following the existing patterns in `test_upgrade.py`.

9. **Docs tables are edited by hand.** sync.py only prints a reminder about them. Remove the v1.34.2 table, add a v1.38.0 table from the sync.py summary and the resolved compatibility data, update the default-version text and example, and change the "no longer supported" note to v1.34.

## Risks / Trade-offs

- [Calico v3.32.2 on Kubernetes 1.38 is a combination nobody has used yet] → It is the version already shipped with 1.37, and the manual real-environment test covers it.
- [csi-snapshot-controller 8.7.1 CRDs differ from 8.5.0, for example new stored versions, and the Helm upgrade of the CRDs fails on clusters that move from v1.37 to v1.38] → Diff the CRDs during chart creation. The manual test should include an upgrade from v1.37.0 to v1.38.0 with the plugin enabled and existing VolumeSnapshot objects.
- [The hand-built 8.7.1 chart has an error that sync.py cannot catch] → Render it with `helm template` during implementation, and cover install/upgrade with the plugin in the manual real-environment test.
- [Users who need volume group snapshots cannot use them] → Volume group snapshots are not supported by this plugin: KubeMarine does not ship the VolumeGroupSnapshot CRDs and keeps the `CSIVolumeGroupSnapshot` gate disabled. Supporting them is out of scope for this change.
- [cinder-csi 2.37.1 is built for Kubernetes 1.37, not 1.38] → This matches the established N-1 pairing; it is validated in manual real-environment testing.
- [sync.py needs broad network access (GitHub, registry.k8s.io, package repos) and must run on Linux] → Run it from the WSL environment with full network access. A partial run leaves the tree inconsistent, so commit only after a clean, complete run.
- [Removing same-minor patch pairs from the compatibility map breaks tests that depend on a patch-level upgrade] → Handled explicitly in the test task list (Decision 8).
- [Users with v1.34 clusters lose their upgrade path in this release] → Documented in the Installation guide note; they use the previous KubeMarine release to reach v1.35 first.

## Migration Plan

There is no data migration. Clusters on v1.35–v1.37 are unaffected because their mappings do not change. Clusters on v1.34 must upgrade to v1.35 with the previous KubeMarine release before using this one. To roll back, revert the change.
