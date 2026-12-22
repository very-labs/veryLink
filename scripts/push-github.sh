#!/usr/bin/env bash
# Push this SHA-256 repository to GitHub (which now supports SHA-256 repos).
#
# The repository was created with hash_algorithm=sha256 through the API, so the
# local commit ids are the same on the remote -- no SHA-1 mirror is needed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOCK="${TMPDIR:-/tmp}/verylink-push.lock"

# Single-flight: concurrent commits must not race on the same push.
if ! mkdir "$LOCK" 2>/dev/null; then
    exit 0
fi
trap 'rmdir "$LOCK" 2>/dev/null || true' EXIT

BR="$(git -C "$ROOT" rev-parse --abbrev-ref HEAD)"
case "$BR" in
    main | master) ;;
    *)
        echo "skip push: branch $BR is not main"
        exit 0
        ;;
esac

GIT_SSH_COMMAND="ssh -o BatchMode=yes -o ConnectTimeout=10" \
    git -C "$ROOT" push --quiet origin "refs/heads/$BR:refs/heads/$BR"
echo "pushed $BR $(git -C "$ROOT" rev-parse --short "$BR")"
