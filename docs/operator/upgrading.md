# Upgrading

```bash
# set the new image in config/openshift/kustomization.yaml
oc apply -k config/openshift
oc -n decoy-system rollout status deploy/decoy-operator
```

## What happens during the rollout

- **No lost alerts.** Each old replica stops taking new connections and
  finishes the alerts it has before it exits.
- **No missed pods.** New replicas take traffic only once fully started,
  so pods created during the rollout still get decoys.
- **Decoys are untouched.** A restart changes nothing that was placed.

## CRD changes

The API is `v1alpha1` and may change between releases. The release notes
say when a change needs action.

- **Fields removed from a CRD are pruned by the API server.** If objects
  were created through a removed field, delete the resources that used it
  **before** upgrading, while the old operator can still clean up. The
  move of honey endpoints from `DecoyPolicy.spec.honeyEndpoints` to the
  `HoneyEndpoint` kind was such a change.
- **Apply new CRDs before the new operator.** `oc apply -k` does both, CRDs
  first.

## After upgrading

Check that `Ready`, `AlertsProgrammed` and `DetectionVerified` are True on
every policy. Then run the OpenShift test kit if you have a test cluster
([Testing](../developer/testing.md#openshift-test-kit)).
