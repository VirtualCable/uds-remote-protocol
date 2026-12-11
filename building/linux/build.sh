#!/bin/sh
# BSD 3-Clause License
# Copyright (c) 2026, Virtual Cable S.L.
# All rights reserved.
# Authors: Janier Rodríguez, jrodriguez at virtualcable dot es

# Builds the Linux server and service inside the uds-rp-builder-linux
# container. Run from building/linux/:
#
#   ./build.sh                  # release build of server + service
#   PROFILE=dev ./build.sh      # cargo profile (default: release)
#   JOBS=8 ./build.sh           # cargo parallelism (default: all cores)
#
# The cargo cache lives in the named volume udsrp-target-linux; the binaries
# are copied out to the repo's target-linux/<profile>/.
set -eu

IMAGE=${IMAGE:-uds-rp-builder-linux}
PROFILE=${PROFILE:-release}
JOBS=${JOBS:-$(nproc)}
VOLUME=${VOLUME:-udsrp-target-linux}
FEATURES=${FEATURES:-wayland,wayland-headless,ladder,vp9,jpeg}

cd "$(dirname "$0")"
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -t "$IMAGE" .

PROJECT_DIR=$(cd ../.. && pwd)
OUT_DIR=$([ "$PROFILE" = dev ] && echo debug || echo "$PROFILE")

docker run --rm -e CARGO_BUILD_JOBS="$JOBS" -e CARGO_HOME=/out/.cargo \
    -v "$PROJECT_DIR:/crate" -v "$VOLUME:/out" "$IMAGE" \
    sh -c "cargo build --profile $PROFILE -p server --features $FEATURES --bins \
        && cargo build --profile $PROFILE -p service --bins \
        && mkdir -p target-linux/$PROFILE \
        && find /out/$OUT_DIR -maxdepth 1 -type f -executable -exec cp {} target-linux/$PROFILE/ \; \
        && chown -R $(id -u):$(id -g) target-linux"
