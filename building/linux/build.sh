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
#   FEATURES=... ./build.sh     # server features (default below)
#
# Keep x11 in FEATURES: without it X11 sessions stream a black screen, and the
# only trace is a capture error in the agent's stderr.
#
# The cargo cache lives in the named volume udsrp-target-linux; the binaries
# are copied out to the repo's target-linux/<profile>/.
set -eu

IMAGE=${IMAGE:-uds-rp-builder-linux}
PROFILE=${PROFILE:-release}
JOBS=${JOBS:-$(nproc)}
VOLUME=${VOLUME:-udsrp-target-linux}
FEATURES=${FEATURES:-wayland,wayland-headless,x11,ladder,vp9,jpeg}

cd "$(dirname "$0")"
# docker build reuses cached layers, so running it every time keeps the image
# in step with the Dockerfile.
docker build -t "$IMAGE" .

PROJECT_DIR=$(cd ../.. && pwd)
OUT_DIR=$([ "$PROFILE" = dev ] && echo debug || echo "$PROFILE")

docker run --rm \
    -e CARGO_BUILD_JOBS="$JOBS" -e CARGO_HOME=/out/.cargo \
    -e PROFILE="$PROFILE" -e OUT_DIR="$OUT_DIR" -e FEATURES="$FEATURES" \
    -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
    -v "$PROJECT_DIR:/crate" -v "$VOLUME:/out" "$IMAGE" \
    sh -c 'cargo build --locked --profile "$PROFILE" -p server --features "$FEATURES" --bins \
        && cargo build --locked --profile "$PROFILE" -p service --bins \
        && mkdir -p "target-linux/$PROFILE" \
        && for bin in server login-probe udsrp-cups-backend udsrp-service; do \
             cp "/out/$OUT_DIR/$bin" "target-linux/$PROFILE/"; \
           done \
        && chown -R "$HOST_UID:$HOST_GID" target-linux'
