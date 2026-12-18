# AGENTS.md

KubeMarine is a Python CLI/package for Kubernetes cluster install and
maintenance. There is no product CRD, REST API, or database. User-facing
contracts are inventory YAML validated by JSON Schema, CLI procedures, and
bundled defaults/compatibility maps.

## Repository Layout

| Path | Role |
|------|------|
| `kubemarine/` | Main Python package (`core/`, `procedures/`, `plugins/`, `kubernetes/`, `cri/`, `patches/`) |
| `kubemarine/resources/schemas/` | JSON Schema for `cluster.yaml` and procedure inventories |
| `kubemarine/resources/configurations/` | `defaults.yaml`, `globals.yaml`, Kubernetes compatibility maps |
| `kubemarine/plugins/yaml/` | Upstream plugin manifests (`*-original.yaml`) |
| `kubemarine/plugins/charts/` | Vendored Helm charts for plugins (Headlamp, Envoy Gateway, CSI, …) |
| `test/unit/` | Unit tests (`unittest`) |
| `docs/public/`, `docs/internal/`, `docs/design/` | User docs, maintainer runbooks, design notes |
| `examples/` | Sample `cluster.yaml` / `procedure.yaml` |
| `ci/` | Integration-test inventories (`default_cluster.yaml`, `extended_cluster.yaml`) |
| `scripts/ci/`, `scripts/thirdparties/` | Binary/package build helpers; third-party sync tool |
| `.github/workflows/` | CI: unit/lint (`tests.yaml`), build/release (`ci.yaml`), integration (`integration_tests.yaml`) |

Architecture and procedure details: [docs/public/Installation.md](docs/public/Installation.md),
[docs/public/Maintenance.md](docs/public/Maintenance.md),
[docs/public/PackageExtension.md](docs/public/PackageExtension.md).
Patches: [docs/internal/Patches.md](docs/internal/Patches.md).

## Compatibility Rules

All changes that affect existing clusters or inventories MUST stay backward
compatible unless a human explicitly approves a break.

### Inventory JSON Schema (primary contract)

- Schemas live under `kubemarine/resources/schemas/` (`cluster.json` and
  procedure files such as `upgrade.json`, `migrate_kubemarine.json`).
- Add new inventory knobs only as **optional** fields with defaults in
  `kubemarine/resources/configurations/defaults.yaml` (and docs under
  `docs/public/` when user-visible).
- Do **not** rename, remove, or change the meaning of existing schema fields,
  requiredness, or enums.
- Trigger: after any schema or enrichment change, run
  `python -m unittest discover -s test/unit -t test/unit -p 'test_schema.py'`
  and related inventory tests. Pass: exit code `0`.
- If a breaking inventory change is unavoidable, **stop and ask** before
  coding. A migration patch under `kubemarine/patches/` is usually required
  (see [docs/internal/Patches.md](docs/internal/Patches.md)).

### Defaults, CLI, and upgrade paths

- Do not change semantics of keys already present in `defaults.yaml` /
  `globals.yaml` without a `migrate_kubemarine` patch and human approval.
- Do not rename or remove public CLI procedures listed in
  `kubemarine/__main__.py` (`install`, `upgrade`, `backup`, …) or their
  established flags without human approval.
- Dropping a Kubernetes version from
  `kubemarine/resources/configurations/compatibility/kubernetes_versions.yaml`
  (`compatibility_map`) or changing recommended third-party versions for an
  already shipped K8s version requires human approval.
- Vendored chart files under `kubemarine/plugins/charts/` are upstream
  artifacts; user-facing knobs belong in inventory schemas/defaults, not in
  ad-hoc chart `values.yaml` edits.

This repository has **no** CRD API versions, product REST API, or DB
migrations. Do not invent those contracts.

## Prohibited Actions

- Do not hand-edit generated files listed in **Generated Files** below.
- Do not run `bumpver`, create/push git tags, or cut a release unless the
  user explicitly asks (see [docs/internal/Release.md](docs/internal/Release.md)).
- Do not force-push `main` or release `*_branch` branches.
- Do not commit secrets, private keys, or real cluster credentials.
- Do not weaken `[tool.pylint]` `fail-on` / `disable` lists in
  `pyproject.toml` without human approval.
- Do not run install/upgrade/restore or other procedures against a real
  customer cluster unless the user explicitly requests it and supplies the
  inventory.

## Generated Files

Do not edit these by hand. Regenerate on **Linux** (the sync tool refuses
other OS):

```bash
python scripts/thirdparties/sync.py
# refresh upstream plugin manifests as well:
python scripts/thirdparties/sync.py --refresh-manifests
```

Managed / overwritten by that tool:

- `kubemarine/resources/configurations/compatibility/internal/thirdparties.yaml`
- `kubemarine/resources/configurations/compatibility/internal/packages.yaml`
- `kubemarine/resources/configurations/compatibility/internal/kubernetes_images.yaml`
- `kubemarine/resources/configurations/compatibility/internal/plugins.yaml`
- `kubemarine/resources/configurations/compatibility/kubernetes_versions.yaml`
  (`kubernetes_versions` section synced from `compatibility_map`)
- `kubemarine/patches/software_upgrade.yaml` (structure; package upgrade
  entries may still be set manually after sync)
- `kubemarine/plugins/yaml/*-original.yaml` (with `--refresh-manifests`)

Manual input before sync: edit `compatibility_map` in
`kubernetes_versions.yaml`, then run sync. Pass: sync exits `0` and
`git status` shows only the expected sync diffs.

When bumping the `cryptography` dependency in `pyproject.toml`, regenerate
`scripts/ci/custom-hooks/hook-cryptography.py` using the commented procedure
inside that file (must be run on macOS arm64). Pass: binary build /
`kubemarine selftest` still succeeds in CI.

`ipip_check.gz` is produced in the Docker image from
`kubemarine/resources/scripts/source/ipip_check/`; do not commit a hand-built
binary into the tree.

## How to Test Changes

Install editable package (Python ≥ 3.8; CI uses 3.12 for most jobs):

```bash
python -m pip install -e '.[pylint,mypy]'
python -m pip install -r requirements-pyinstaller.txt   # needed for pylint job
python -m pip install radon xenon coverage
```

| When | Command | Pass condition |
|------|---------|----------------|
| After any Python change | `python -m unittest discover -s test/unit -t test/unit` | exit `0` |
| After schema / inventory / enrichment changes | same discover, or target `test/unit/core/test_schema.py`, `test/unit/test_inventory.py` | exit `0` |
| After any Python change | `pylint kubemarine scripts test` | exit `0` (see `[tool.pylint]` in `pyproject.toml`) |
| After any Python change | `mypy` | exit `0` (`[tool.mypy]` covers `kubemarine`, `scripts`) |
| After non-trivial Python change | `radon cc kubemarine scripts -a` then `xenon -a A kubemarine scripts` | xenon exit `0` (complexity grade A) |
| Optional coverage | `coverage run -m unittest discover -s test/unit -t test/unit` then `coverage report -m` | run completes; no CI threshold enforced locally |
| After `Dockerfile` / packaging / entrypoint changes | `docker build -t kubemarine --build-arg BUILD_TYPE=test .` then `docker run --entrypoint=python3 kubemarine -m unittest discover -s /opt/kubemarine/test/unit -t /opt/kubemarine/test/unit` | both exit `0` |
| After third-party / plugin version map changes | `python scripts/thirdparties/sync.py` (Linux) then unit tests above | sync + tests exit `0` |
| Full install path (expensive; CI only unless asked) | workflows in `.github/workflows/integration_tests.yaml` using `ci/*.yaml` | CI green |

### Definition of done

A change is ready when, on the touched codepaths:

1. Unit tests, `pylint`, and `mypy` all exit `0`.
2. `xenon -a A kubemarine scripts` exits `0` if Python under `kubemarine/` or
   `scripts/` changed.
3. Inventory/schema changes have matching schema unit tests green and docs
   under `docs/public/` updated for any new user-visible field.
4. Sync-managed files were regenerated with `scripts/thirdparties/sync.py`,
   not hand-edited.
5. No release tag / `bumpver` was performed unless the user asked.
