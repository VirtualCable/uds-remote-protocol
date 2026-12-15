// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com

//! Generates the Linux IFDHandler bindings from the installed PC/SC headers.

use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=wrapper.h");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }

    let pcsc = pkg_config::Config::new()
        .cargo_metadata(false)
        .probe("libpcsclite")
        .expect("PC/SC Lite development metadata; install libpcsclite-dev");
    let mut builder = bindgen::Builder::default()
        .header("wrapper.h")
        .allowlist_function("IFDH.*")
        .allowlist_type("SCARD_IO_HEADER")
        .allowlist_var("IFD_.*")
        .allowlist_var("TAG_IFD_.*")
        .allowlist_var("MAX_ATR_SIZE")
        .allowlist_var("SCARD_PROTOCOL_T.*")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .derive_default(true);
    for include in pcsc.include_paths {
        builder = builder.clang_arg(format!("-I{}", include.display()));
    }
    let bindings = builder
        .generate()
        .expect("PC/SC Lite IFDHandler bindings; install libpcsclite-dev and libclang");
    let output = PathBuf::from(env::var("OUT_DIR").expect("Cargo provides OUT_DIR"));
    bindings
        .write_to_file(output.join("bindings.rs"))
        .expect("write generated IFDHandler bindings");
}
