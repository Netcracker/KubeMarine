# Proposal

## Why

Since the `rbac.authenticated-issuer-discovery` flag was introduced (default `false`), KubeMarine overrides the Kubernetes default during `deploy.accounts`: it applies the ClusterRoleBinding `kubemarine-unauthenticated-service-account-issuer-discovery`, which grants `system:unauthenticated` access to the service account issuer discovery endpoints (`/.well-known/openid-configuration`, `/openid/v1/jwks`). We were asked to return to the previous state, where KubeMarine keeps the upstream Kubernetes default (these endpoints require authentication) unless the user explicitly opts out.

## What Changes

- **Default flip:** `rbac.authenticated-issuer-discovery` defaults to `true` in `defaults.yaml` and in the `rbac.json` schema `default`. On new installations `deploy.accounts` no longer creates the unauthenticated ClusterRoleBinding; it ensures it is absent (`kubectl delete --ignore-not-found`), the same as today when the flag is `true`.
- **Opt-out unchanged:** setting `rbac.authenticated-issuer-discovery: false` explicitly in `cluster.yaml` keeps working exactly as today and applies the ClusterRoleBinding. The flag name, type, and meaning do not change; only its default value does.
- **Migration:** a new `migrate_kubemarine` patch re-applies the issuer discovery configuration on existing clusters using the effective inventory value. Clusters that rely on the old default lose unauthenticated access (the ClusterRoleBinding is deleted). Clusters that set `false` explicitly keep the binding. The patch description warns about this and tells users to set `false` explicitly (or skip the patch) if their applications need unauthenticated access.
- **Docs:** `docs/public/Installation.md` section "RBAC Authenticated Issuer Discovery" is rewritten: the default is `true`, the Kubernetes default is kept, and `false` is documented as the opt-out for applications that cannot authenticate to the discovery endpoints, with the security warning. The manual `kubectl create clusterrolebinding oidc-reviewer ...` instructions in the Service Account Issuer section are replaced by a pointer to the flag.

**BREAKING (behavioral, for existing clusters after `migrate_kubemarine`):** external clients that fetch issuer discovery or JWKS anonymously will get `401`/`403` unless the inventory sets `rbac.authenticated-issuer-discovery: false`. The inventory contract (field name, type, enum, requiredness) is unchanged, so no inventory migration is needed. This break is requested by the user and is limited to a default value.

## Capabilities

### New Capabilities
- `service-account-issuer-discovery`: How KubeMarine configures anonymous access to the Kubernetes service account issuer discovery endpoints (the `rbac.authenticated-issuer-discovery` flag, its default, its effect during `deploy.accounts`, and how existing clusters are migrated).

### Modified Capabilities
<!-- None: existing specs (etcd-defrag, headlamp-plugin, kubernetes-version-support, paas-check) are not affected. -->

## Impact

- **Code:** `kubemarine/kubernetes_accounts.py` (the in-code fallback `.get("authenticated-issuer-discovery", False)` aligned with the new default); new patch module under `kubemarine/patches/` registered in `kubemarine/patches/__init__.py`.
- **Resources:** `kubemarine/resources/configurations/defaults.yaml`, `kubemarine/resources/schemas/definitions/rbac.json` (`default` only).
- **Docs:** `docs/public/Installation.md` (two places). Release notes should mention the default change and the new patch.
- **Tests:** unit tests for `deploy.accounts` issuer discovery behavior (default vs explicit `false`). The patch has no dedicated unit tests because patches are deleted after each release; it is verified with `migrate_kubemarine --list` and `--describe`.
- **Out of scope:** removing the flag, changing the ClusterRoleBinding name or role, kube-apiserver `--anonymous-auth` settings (see `docs/internal/Hardening.md`), and the `service-account-issuer`/`jwks-uri` apiserver arguments.
