# Tasks

## 1. Default flip

- [x] 1.1 Set `rbac.authenticated-issuer-discovery: true` in `kubemarine/resources/configurations/defaults.yaml`, change `default` to `true` in `kubemarine/resources/schemas/definitions/rbac.json`, and change the fallback in `kubernetes_accounts.handle_authenticated_sa_issuer_discovery` to `.get("authenticated-issuer-discovery", True)`. Update the function docstring if needed. Verify that `python -m unittest discover -s test/unit -t test/unit -p 'test_schema.py'` and `test/unit/test_inventory.py` pass.
- [x] 1.2 Add unit tests (for example `test/unit/test_kubernetes_accounts.py`, using the existing `demo` fake cluster and fake shell) covering: an inventory without the flag enriches to `true` and the handler runs `kubectl delete --ignore-not-found` on the first control-plane node; an explicit `false` is preserved and the handler runs `kubectl apply` with a manifest binding `system:unauthenticated` to `system:service-account-issuer-discovery`; an explicit `true` is preserved. Verify that the new tests pass.
- [x] 1.3 Rewrite "RBAC Authenticated Issuer Discovery" in `docs/public/Installation.md`: default `true` keeps the Kubernetes default (authentication required); `false` is the opt-out that creates `kubemarine-unauthenticated-service-account-issuer-discovery`, with the security warning and the upstream link. In the Service Account Issuer section, replace the manual `kubectl create clusterrolebinding oidc-reviewer ...` example with a pointer to `rbac.authenticated-issuer-discovery: false`, and note that manually created bindings are not managed by KubeMarine. Verify that the TOC anchor `#rbac-authenticated-issuer-discovery` still resolves and no other doc states the old default (`rg -n "authenticated-issuer-discovery" docs`).

## 2. Migration patch

- [x] 2.1 Add `kubemarine/patches/restore_sa_issuer_discovery_authentication.py` with a `RegularPatch` (identifier `restore_sa_issuer_discovery_authentication`) whose action calls `kubernetes_accounts.handle_authenticated_sa_issuer_discovery(res.cluster())` and does not recreate the inventory. The description states that unauthenticated access to the issuer discovery endpoints is removed unless `rbac.authenticated-issuer-discovery: false` is set, and that users can set the flag before migrating or `--force-skip` the patch. Register it in `kubemarine/patches/__init__.py` after `ReinstallEtcdctl()`. Verify that `migrate_kubemarine --list` shows the identifier and `--describe` prints the warning.
- [x] 2.2 Remove the `RestoreSAIssuerDiscoveryAuthenticationTest` class from `test/unit/test_migrate_kubemarine.py`. Patch-specific tests are not kept, because `kubemarine/patches` is cleared after each release and such tests would then fail. Verify that `git diff --quiet -- test/unit/test_migrate_kubemarine.py` exits `0` and that `test_migrate_kubemarine.py` passes.

## 3. Integration checks

- [x] 3.1 Run the full definition-of-done suite from `AGENTS.md`: `python -m unittest discover -s test/unit -t test/unit`, `pylint kubemarine scripts test`, `mypy`, and `xenon -a A kubemarine scripts`. Verify that all exit `0`.
- [x] 3.2 Draft the release-notes entry (default change, BREAKING behavior for clusters that relied on anonymous discovery, the opt-out flag, and the patch identifier) and include it in the PR description. Verify that the PR description contains it.
