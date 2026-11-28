# CI and release

## Pipeline

`.github/workflows/ci.yaml` runs on pull requests, pushes to `main`, and
`v*` tags.

| Job | Runs |
|---|---|
| `verify` | `make verify-generated`, `lint`, `test-race`, `render-check` |
| `envtest` | `make envtest`, once per Kubernetes version in the matrix |
| `vuln` | `make vuln`: govulncheck on the built binary |
| `kind-e2e` | `kind-up`, `kind-deploy`, `kind-e2e`, `kind-load`, and `kind-load` across a rollout; diagnostics on failure |
| `image` | Production image, SBOM, Trivy scan; on tags, push to GHCR, cosign signature and SBOM attestation |
| `openshift-e2e` | The OpenShift test kit, when `OPENSHIFT_SERVER` and `OPENSHIFT_TOKEN` secrets are set |

`.github/workflows/docs.yaml` builds and publishes this site
([Working on the docs](docs.md)).

!!! warning "Not run yet"
    The workflows haven't run on GitHub yet, so action versions and the
    runner environment are unverified. Every `make` target they call has
    been run locally.

## Toolchain

`go.mod`'s `toolchain` line sets the Go version; `make` passes it to the
tools it builds (`controller-gen`, `staticcheck`, `govulncheck`,
`setup-envtest`) through `GOTOOLCHAIN`. Tools built with an older Go fail
to load newer standard-library packages, so keep them in step.

`make vuln` scans the **binary** (`-mode=binary`), so it reports what
ships, not what's only in tests.

## The image

```bash
make image IMG=<registry>/decoy-operator:<tag> VERSION=<version>
```

`Containerfile` builds on UBI 9 `go-toolset` and ships on `ubi-micro`,
both pinned by digest. One binary serves both the operator and
`manager honey`. It runs as non-root, which the restricted-v2 SCC
requires.

To update the bases:

```bash
make image-bases     # prints the current digests and build dates
```

Then put the digests in `Containerfile`.

!!! note "Building locally with podman"
    Red Hat images are signed. If your podman policy requires the Red Hat
    signature, it also needs the sigstore lookaside configuration
    (`registries.d`) to find it. Without it, the pull fails with a
    signature error.

## Releasing

1. Update the image tag in `config/openshift/kustomization.yaml`.
2. `make docs-reference`, and commit any changes.
3. Tag `vX.Y.Z` and push the tag. CI builds, scans, pushes, signs and
   attests the image.

To verify a release image:

```bash
cosign verify ghcr.io/matt-simons/decoy-operator:<version> \
  --certificate-identity-regexp 'https://github.com/matt-simons/decoy-operator/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Dependencies

- **Go modules.** Update controller-runtime together with the
  `k8s.io/*` versions it supports, then run `make check` and the kind
  tests.
- **falco-operator.** The Rulesfile and Config CRs are written as
  unstructured objects; check their schema when moving to a new
  falco-operator version, and update the version in `hack/kind`.
- **envtest versions.** Keep `ENVTEST_VERSIONS` at the oldest and newest
  supported Kubernetes.
