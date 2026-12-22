# kubernetes-version-support Specification

## Purpose

Defines which Kubernetes versions KubeMarine can install and upgrade to, which version it installs by default, and which plugin and thirdparty versions it pairs with each Kubernetes version.

## Requirements

### Requirement: Supported Kubernetes versions
KubeMarine SHALL support exactly the Kubernetes patch versions v1.35.0, v1.36.0, v1.37.0 and v1.38.0, which make up the minors v1.35, v1.36, v1.37 and v1.38. Each of these minors SHALL be marked as supported.

#### Scenario: Install v1.38.0
- **WHEN** a user runs `install` with `services.kubeadm.kubernetesVersion: v1.38.0`
- **THEN** enrichment succeeds, and the cluster is installed using the v1.38.0 binaries, images and plugin versions from the compatibility map

#### Scenario: Upgrade v1.37.0 to v1.38.0
- **WHEN** a user runs `upgrade` on a v1.37.0 cluster with `upgrade_plan: [v1.38.0]`
- **THEN** the upgrade plan passes validation and the upgrade proceeds to v1.38.0

#### Scenario: Skipping a minor is rejected
- **WHEN** a user runs `upgrade` on a v1.36.0 cluster with `upgrade_plan: [v1.38.0]`
- **THEN** the procedure fails with the error that the minor version rises by more than one

### Requirement: Kubernetes v1.34 is no longer supported
KubeMarine SHALL reject Kubernetes v1.34.1 and v1.34.2, both as the version to install and as the current version of a cluster being upgraded. Users SHALL upgrade v1.34 clusters to v1.35 using an earlier KubeMarine release first.

#### Scenario: Install v1.34 rejected
- **WHEN** a user runs `install` with `services.kubeadm.kubernetesVersion: v1.34.2`
- **THEN** the procedure fails with error KME0008, listing the allowed versions, and v1.34 is not among them

#### Scenario: Upgrade from v1.34 rejected
- **WHEN** a user runs `upgrade` on a cluster whose inventory has `kubernetesVersion: v1.34.2`, with `upgrade_plan: [v1.35.0]`
- **THEN** the procedure fails with error KME0008 for v1.34.2

### Requirement: Default Kubernetes version
When `services.kubeadm.kubernetesVersion` is not specified, KubeMarine SHALL use v1.37.0.

#### Scenario: Version omitted
- **WHEN** a user runs `install` without `services.kubeadm.kubernetesVersion`
- **THEN** the enriched inventory has `services.kubeadm.kubernetesVersion: v1.37.0`

### Requirement: Software versions for Kubernetes v1.38.0
For Kubernetes v1.38.0, KubeMarine SHALL use crictl v1.38.0, openstack-cinder-csi 2.37.1 and csi-snapshot-controller 8.7.1. For calico, nginx-ingress-controller, envoy-gateway, kubernetes-dashboard, headlamp, local-path-provisioner and alpine it SHALL use the same versions as for v1.37.0.

#### Scenario: Default plugin versions on v1.38.0
- **WHEN** a cluster with `kubernetesVersion: v1.38.0` is enriched without plugin version overrides
- **THEN** `plugins.openstack-cinder-csi.version` is `2.37.1`, `plugins.csi-snapshot-controller.version` is `8.7.1`, and the crictl thirdparty resolves to v1.38.0

#### Scenario: Unchanged plugins on v1.38.0
- **WHEN** a cluster with `kubernetesVersion: v1.38.0` is enriched without plugin version overrides
- **THEN** the calico (`v3.32.2`), nginx-ingress-controller, envoy-gateway, kubernetes-dashboard, headlamp and local-path-provisioner versions equal those used for v1.37.0

#### Scenario: csi-snapshot-controller 8.7.1 installation
- **WHEN** the csi-snapshot-controller plugin is installed on a v1.38.0 cluster
- **THEN** it deploys the `snapshot-controller:v8.7.1` image and the VolumeSnapshot CRDs from upstream external-snapshotter v8.7.1, does not install VolumeGroupSnapshot CRDs, runs the controller with `--feature-gates=CSIVolumeGroupSnapshot=false`, and the `installation.registry`, `values` and `additionalResources` options work as they do with 8.5.0

### Requirement: Existing versions keep their software mapping
Adding v1.38.0 and removing v1.34 SHALL NOT change the plugin, thirdparty, package or image versions mapped to v1.35.0, v1.36.0 or v1.37.0, so no software upgrade patch is needed for existing clusters.

#### Scenario: v1.37.0 mapping unchanged
- **WHEN** a cluster with `kubernetesVersion: v1.37.0` is enriched after this change
- **THEN** the resolved plugin, thirdparty and image versions are identical to those before this change, including `csi-snapshot-controller` 8.5.0

### Requirement: Compatibility data stays consistent with the synchronization tool
All derived compatibility data SHALL be exactly what `scripts/thirdparties/sync.py` produces from the manually maintained `compatibility_map` entries. That data covers the internal compatibility maps, the supported-versions section, the software upgrade configuration and the plugin manifests. The default version SHALL exist in the compatibility map.

#### Scenario: Re-running sync is a no-op
- **WHEN** `scripts/thirdparties/sync.py` is run on the final state of the change
- **THEN** it completes successfully and leaves no changes in the working tree

### Requirement: Documented supported versions
The public documentation SHALL list exactly the supported Kubernetes versions with their dependent component versions, SHALL state the default version, and SHALL state that v1.34 is no longer supported.

#### Scenario: Installation guide reflects support window
- **WHEN** a user reads the "Supported Versions" section of `docs/public/Installation.md`
- **THEN** it has dependent-component tables for v1.35.0, v1.36.0, v1.37.0 and v1.38.0 and none for v1.34, notes that v1.34 is no longer supported, and the Kubernetes version section names v1.37.0 as the default
