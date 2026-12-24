# Spec Delta

## Purpose

Defines how KubeMarine controls anonymous access to the Kubernetes service account issuer discovery endpoints, keeping the upstream Kubernetes default unless the user explicitly opts out.

## ADDED Requirements

### Requirement: Kubernetes default is kept by default
The `rbac.authenticated-issuer-discovery` inventory flag SHALL default to `true`. When the flag is `true`, KubeMarine SHALL NOT grant `system:unauthenticated` access to the service account issuer discovery endpoints, so they require authentication as in upstream Kubernetes.

#### Scenario: New cluster without the flag
- **GIVEN** a `cluster.yaml` that does not set `rbac.authenticated-issuer-discovery`
- **WHEN** the `install` procedure runs the `deploy.accounts` task
- **THEN** the ClusterRoleBinding `kubemarine-unauthenticated-service-account-issuer-discovery` does not exist in the cluster
- **AND** anonymous requests to `/.well-known/openid-configuration` and `/openid/v1/jwks` are rejected by kube-apiserver

#### Scenario: Enriched inventory shows the new default
- **GIVEN** a `cluster.yaml` that does not set `rbac.authenticated-issuer-discovery`
- **WHEN** the inventory is enriched
- **THEN** the enriched value of `rbac.authenticated-issuer-discovery` is `true`

#### Scenario: Stale binding is removed
- **GIVEN** the flag is `true` and the ClusterRoleBinding `kubemarine-unauthenticated-service-account-issuer-discovery` exists in the cluster
- **WHEN** the `deploy.accounts` task runs
- **THEN** the ClusterRoleBinding is deleted
- **AND** the task does not fail if the ClusterRoleBinding is already absent

### Requirement: Explicit opt-out allows unauthenticated discovery
When `rbac.authenticated-issuer-discovery` is explicitly set to `false`, the `deploy.accounts` task SHALL ensure the ClusterRoleBinding `kubemarine-unauthenticated-service-account-issuer-discovery` exists and binds the group `system:unauthenticated` to the ClusterRole `system:service-account-issuer-discovery`.

#### Scenario: Opt-out on install
- **GIVEN** a `cluster.yaml` with `rbac.authenticated-issuer-discovery: false`
- **WHEN** the `deploy.accounts` task runs
- **THEN** the ClusterRoleBinding `kubemarine-unauthenticated-service-account-issuer-discovery` exists with subject group `system:unauthenticated` and role `system:service-account-issuer-discovery`

#### Scenario: Inventory contract is unchanged
- **GIVEN** an existing `cluster.yaml` that sets `rbac.authenticated-issuer-discovery` to `true` or `false`
- **WHEN** the inventory is validated against the `cluster.yaml` JSON schema
- **THEN** validation succeeds and the explicit value is preserved after enrichment

### Requirement: Existing clusters are migrated to the new default
KubeMarine SHALL provide a `migrate_kubemarine` patch that re-applies the issuer discovery configuration on existing clusters according to the effective (enriched) value of `rbac.authenticated-issuer-discovery`. The patch SHALL NOT modify the inventory.

#### Scenario: Cluster relying on the old default
- **GIVEN** an existing cluster whose `cluster.yaml` does not set `rbac.authenticated-issuer-discovery` and that has the ClusterRoleBinding `kubemarine-unauthenticated-service-account-issuer-discovery`
- **WHEN** `migrate_kubemarine` applies the patch
- **THEN** the ClusterRoleBinding is deleted
- **AND** `cluster.yaml` is not changed

#### Scenario: Cluster with explicit opt-out
- **GIVEN** an existing cluster whose `cluster.yaml` sets `rbac.authenticated-issuer-discovery: false`
- **WHEN** `migrate_kubemarine` applies the patch
- **THEN** the ClusterRoleBinding `kubemarine-unauthenticated-service-account-issuer-discovery` still exists

#### Scenario: Patch is discoverable and skippable
- **WHEN** the user runs `migrate_kubemarine --list` and `migrate_kubemarine --describe <patch identifier>`
- **THEN** the patch is listed and its description states that unauthenticated issuer discovery access is removed unless `rbac.authenticated-issuer-discovery: false` is set
- **AND** the patch can be skipped with `--force-skip`
