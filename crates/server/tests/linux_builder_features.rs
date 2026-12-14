// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Janier Rodríguez, jrodriguez at virtualcable dot es

//! The Linux builder script (`building/linux/build.sh`) run against a fake
//! `docker` that only records its arguments: which server features reach the
//! container build.
#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;

const FAKE_DOCKER: &str = "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$DOCKER_LOG\"\n";

/// Runs build.sh with `features` (None = the script's default) and returns the
/// `FEATURES=` value handed to `docker run`.
fn features_sent_to_docker(features: Option<&str>) -> String {
    let fake_bin = tempfile::tempdir().expect("temp dir");
    let docker = fake_bin.path().join("docker");
    fs::write(&docker, FAKE_DOCKER).expect("fake docker");
    fs::set_permissions(&docker, fs::Permissions::from_mode(0o755)).expect("chmod");
    let log = fake_bin.path().join("docker.log");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../building/linux/build.sh");

    let mut command = Command::new("sh");
    command
        .arg(script)
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", fake_bin.path().display()),
        )
        .env("DOCKER_LOG", &log)
        .env_remove("FEATURES");
    if let Some(features) = features {
        command.env("FEATURES", features);
    }
    assert!(command.status().expect("build.sh").success());

    let calls = fs::read_to_string(&log).expect("docker log");
    calls
        .lines()
        .find_map(|arg| arg.strip_prefix("FEATURES="))
        .expect("docker run gets FEATURES")
        .to_string()
}

#[test]
fn the_default_build_captures_x11_sessions() {
    let features = features_sent_to_docker(None);
    assert!(
        features.split(',').any(|feature| feature == "x11"),
        "{features}"
    );
}

#[test]
fn explicit_features_reach_the_container_unchanged() {
    assert_eq!(features_sent_to_docker(Some("x11,vp9")), "x11,vp9");
}
