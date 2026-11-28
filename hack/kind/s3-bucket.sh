#!/usr/bin/env bash
# Creates the "evidence" bucket in the kind S3 store, once it accepts commands.
set -euo pipefail
for _ in $(seq 30); do
  out=$(kubectl -n decoy-s3 exec deploy/s3 -- sh -c 'echo "s3.bucket.create -name evidence" | weed shell' 2>&1 || true)
  if kubectl -n decoy-s3 exec deploy/s3 -- sh -c 'echo "s3.bucket.list" | weed shell' 2>/dev/null | grep evidence >/dev/null; then
    echo "bucket evidence ready"
    exit 0
  fi
  sleep 2
done
echo "could not create the bucket: $out" >&2
exit 1
