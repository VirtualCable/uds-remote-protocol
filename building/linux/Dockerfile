# BSD 3-Clause License
# Copyright (c) 2026, Virtual Cable S.L.
# All rights reserved.
# Authors: Janier Rodríguez, jrodriguez at virtualcable dot es

# UDS Remote Protocol — Linux builder image (Debian 13).
# Toolchain and system libraries for the Linux server (Wayland portal and
# headless wlroots backends, PipeWire, PAM) and the service runner.
# libpipewire-0.3 is found through pkg-config by libspa-sys; on distros that
# keep its .pc elsewhere, export PKG_CONFIG_PATH before building.
FROM rust:1-trixie

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential pkg-config cmake nasm clang libclang-dev \
        libpipewire-0.3-dev libpam0g-dev libwayland-dev libxkbcommon-dev wayland-protocols \
        libvpx-dev libturbojpeg0-dev libopus-dev libwebp-dev \
        libpcsclite-dev libsdl2-dev libasound2-dev \
    && rm -rf /var/lib/apt/lists/*

RUN rustup component add clippy rustfmt

ENV CARGO_TARGET_DIR=/out
WORKDIR /crate
