# Developer guide

For contributors **changing** decoy-operator. To run it, see the
[Operator guide](../operator/index.md).

| Page | What's there |
|---|---|
| [Architecture](architecture.md) | Components, code layout, the main flows, design decisions |
| [Alert processing and bursts](alert-processing.md) | How the receiver keeps up with attack-speed alert floods; load-test results |
| [Lifecycle](lifecycle.md) | Readiness, lossless drain, ownership recovery, certificate rotation, scale |
| [Local environment](local-environment.md) | kind with falco-operator, Falco and ingress-nginx; attack and load scripts |
| [Testing](testing.md) | Unit, envtest, consistency, end-to-end, load and OpenShift tests, and when to run which |
| [CI and release](build.md) | The pipeline, the image, signing, dependency and base-image updates |
| [Working on the docs](docs.md) | This site, and the generated reference pages |

## Quick start

```bash
make check                          # lint, vuln, race tests, envtest, render checks
make kind-up kind-deploy kind-e2e   # full local stack and end-to-end test
```

Requirements:
- Go, the version is set by `go.mod`'s toolchain line and fetched
  automatically;
- podman or docker;
- `kind`, `kubectl`;
- Python 3, for the docs.

## Before sending a change

- `make generate manifests`, if you changed `api/` or RBAC markers.
- `make docs-reference`, if you changed flags or the API.
- `make check` passes.
- `make kind-deploy kind-e2e`, for changes to the controller, webhook,
  receivers or manifests.
- New behaviour has a test, and you've seen that test fail without the
  change.
