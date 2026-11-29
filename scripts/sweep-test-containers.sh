#!/usr/bin/env bash
#
# Remove the Redis containers this repository's tests started and did not stop.
#
# testcontainers-rs stops a container only when its handle is dropped, and runs no reaper
# container, so a test binary that is killed (a timeout's SIGKILL, a cancelled run) leaves the
# container running for good. Every container the suites start carries the label below, and
# only containers with that label are touched here, so a sweep never reaches another project's
# containers. A container younger than the age bound may belong to a run still in progress, so it
# is left alone.
#
# Usage:
#   scripts/sweep-test-containers.sh            # remove labelled containers older than 6 hours
#   SWEEP_MIN_AGE_HOURS=0 scripts/sweep-test-containers.sh
#
# Without a reachable Docker daemon there is nothing to sweep, and the script exits 0.

set -uo pipefail

label="one.bymax.test-container=rust-auth"
min_age_hours="${SWEEP_MIN_AGE_HOURS:-6}"

if ! docker info >/dev/null 2>&1; then
  echo "sweep: no Docker daemon reachable; nothing to sweep"
  exit 0
fi

ids=$(docker ps -aq --filter "label=${label}")
if [ -z "${ids}" ]; then
  echo "sweep: no labelled test containers"
  exit 0
fi

# `docker inspect` prints the creation time in RFC 3339 with nanoseconds; Python parses it the
# same way on Linux and macOS, where `date` does not.
stale=$(echo "${ids}" | xargs docker inspect --format '{{.Id}} {{.Created}}' | python3 -c '
import sys, datetime
bound = float(sys.argv[1]) * 3600
now = datetime.datetime.now(datetime.timezone.utc)
for line in sys.stdin:
    cid, created = line.split()
    stamp = datetime.datetime.fromisoformat(created[:26].rstrip("Z") + "+00:00")
    if (now - stamp).total_seconds() >= bound:
        print(cid)
' "${min_age_hours}")

if [ -z "${stale}" ]; then
  echo "sweep: labelled test containers are all younger than ${min_age_hours} h"
  exit 0
fi
echo "${stale}" | xargs docker rm -f >/dev/null && echo "sweep: removed $(echo "${stale}" | wc -l | tr -d ' ') stale test container(s)"
