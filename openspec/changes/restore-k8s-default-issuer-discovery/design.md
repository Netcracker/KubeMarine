# Design

## Context

- `kubernetes_accounts.handle_authenticated_sa_issuer_discovery(cluster)` reads `rbac.authenticated-issuer-discovery` and runs `kubectl apply` (flag `false`) or `kubectl delete --ignore-not-found` (flag `true`) on the first control-plane node for a fixed ClusterRoleBinding manifest named `kubemarine-unauthenticated-service-account-issuer-discovery`. It is called at the start of `kubernetes_accounts.install()`, the `deploy.accounts` task, which is idempotent.
- The default lives in three places: `defaults.yaml` (`rbac.authenticated-issuer-discovery: false`), the `rbac.json` schema `default`, and the in-code fallback `.get(..., False)`.
- The feature was introduced in commit `806c8348` together with a `RegularPatch` (`configure_sa_issuer_discovery`) that simply called the handler. Patches are cleared after each release, so that module no longer exists.
- `docs/internal/Patches.md` "Change Default Behavior" describes persisting the *old* default into existing inventories. This change asks for the opposite, so that pattern is deliberately not used.

## Goals / Non-Goals

**Goals:**
- Change only the default value; reuse the existing handler and manifest unchanged.
- Existing clusters converge to the new default through `migrate_kubemarine`, while an explicit `false` in `cluster.yaml` is honored.

**Non-Goals:**
- Refactoring `handle_authenticated_sa_issuer_discovery` or renaming the ClusterRoleBinding.
- Detecting whether external applications currently depend on anonymous discovery access.

## Decisions

1. **Flip the default in all three places.** Set `true` in `defaults.yaml`, `rbac.json` (`default`), and the in-code fallback. The fallback is effectively dead after enrichment, but leaving it at `False` would contradict the documented default. Alternative: change only `defaults.yaml`. Rejected because the schema `default` is user-visible in IDE tooltips and generated references.

2. **Migration as a `RegularPatch` that calls the existing handler.** The action is `kubernetes_accounts.handle_authenticated_sa_issuer_discovery(res.cluster())`. It uses the enriched inventory, so an explicit `false` keeps the binding and an absent value deletes it. `kubectl delete --ignore-not-found` makes it safe on clusters that never had the binding or were installed with `--tasks` excluding `deploy.accounts`. Proposed identifier: `restore_sa_issuer_discovery_authentication`.
   - Alternative A: `install.run_tasks(res, ['deploy.accounts'])`. Rejected: it also re-applies every `rbac.accounts` entry and regenerates `account-tokens.yaml`, which is out of scope.
   - Alternative B: `InventoryOnlyPatch` that writes `authenticated-issuer-discovery: false` into old inventories (the "Change Default Behavior" pattern). Rejected: it preserves the overridden behavior, contrary to the request.
   - Alternative C: reuse the old identifier `configure_sa_issuer_discovery`. Rejected: an identifier with a new meaning confuses users reading old release notes; a new name states the intent.

3. **Patch description carries the warning.** `--describe` text states the effect (binding removed unless `rbac.authenticated-issuer-discovery: false`) and the two ways to keep the old behavior: set the flag to `false` in `cluster.yaml` before migrating, or `--force-skip` the patch. Setting the flag is preferred because a later `install --tasks deploy.accounts` would otherwise delete the binding anyway.

4. **Docs.** Rewrite "RBAC Authenticated Issuer Discovery" in `Installation.md` to say the default is `true` (Kubernetes default) and that `false` opts out, with the existing security warning. In the Service Account Issuer section, replace the manual `kubectl create clusterrolebinding oidc-reviewer ...` example with a pointer to the flag, so users do not create a second binding that KubeMarine does not manage.

## Risks / Trade-offs

- [Applications on existing clusters that fetch JWKS anonymously start failing after migration] → Warning in the patch description and release notes; documented opt-out via `false`; patch is skippable.
- [Users who created their own binding (for example `oidc-reviewer` from the old docs) keep anonymous access] → Acceptable: KubeMarine only manages its own named binding. Docs note that manually created bindings are not touched.
- [Old Kubemarine and new Kubemarine disagree on the default for the same inventory] → Expected for a default change; the patch aligns the cluster to the version doing the migration.

## Migration Plan

1. Release notes announce the default change and the patch identifier.
2. Users who need anonymous discovery set `rbac.authenticated-issuer-discovery: false` in `cluster.yaml` before running `migrate_kubemarine`.
3. `migrate_kubemarine` runs the patch. Rollback: set the flag to `false` and run `kubemarine install --tasks deploy.accounts` (re-creates the binding).
