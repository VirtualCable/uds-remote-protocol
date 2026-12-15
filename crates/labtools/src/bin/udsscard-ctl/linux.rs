// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com

//! Unix-socket counterpart of the Windows smartcard lab harness.

use std::io::BufRead;
use std::net::Shutdown;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;

use anyhow::{Context, bail};
use udsscard_proto::{
    CMD_EJECT_CARD, CMD_INJECT_CARD, IO_RESP_OK_UNIX, IO_TRANSMIT, read_frame, write_frame,
};

const DEFAULT_ATR: &str = "3b8901455544532d43617264 96";
const SOCKET_PATH: &str = "/run/uds-rp/smartcard/0.sock";

fn parse_hex(value: &str) -> anyhow::Result<Vec<u8>> {
    let clean: String = value
        .chars()
        .filter(|character| !character.is_whitespace() && *character != ':')
        .collect();
    if !clean.len().is_multiple_of(2) {
        bail!("hex string must have an even number of digits");
    }
    (0..clean.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&clean[index..index + 2], 16)
                .with_context(|| format!("bad hex byte at offset {index}"))
        })
        .collect()
}

fn hex_of(data: &[u8]) -> String {
    data.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn bind() -> anyhow::Result<UnixListener> {
    let path = PathBuf::from(SOCKET_PATH);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_socket() => std::fs::remove_file(&path)?,
        Ok(_) => bail!("refusing to replace non-socket {}", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

fn transmit() -> anyhow::Result<()> {
    let context = pcsc::Context::establish(pcsc::Scope::System)?;
    let mut readers_buffer = [0u8; 2048];
    let mut readers = context.list_readers(&mut readers_buffer)?;
    let reader = readers.next().context("no PC/SC reader")?;
    let card = context.connect(
        reader,
        pcsc::ShareMode::Shared,
        pcsc::Protocols::T0 | pcsc::Protocols::T1,
    )?;
    let mut response = [0u8; 256];
    let response = card.transmit(&[0x00, 0xA4, 0x00, 0x00], &mut response)?;
    println!("APDU response: {}", hex_of(response));
    Ok(())
}

pub fn run() -> anyhow::Result<()> {
    let mut atr = parse_hex(DEFAULT_ATR)?;
    let mut auto_inject = true;
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|arg| arg == "transmit") {
        return transmit();
    }
    if args.first().is_none_or(|arg| arg != "run") {
        bail!("usage: udsscard-ctl run [--atr HEX] [--no-auto-inject] | transmit");
    }
    let mut index = 1;
    while index < args.len() {
        match args[index].as_str() {
            "--atr" => {
                index += 1;
                atr = parse_hex(args.get(index).context("--atr needs a hex value")?)?;
            }
            "--no-auto-inject" => auto_inject = false,
            other => bail!("unknown argument: {other}"),
        }
        index += 1;
    }

    let listener = bind()?;
    println!("[ctl] waiting for PC/SC on {SOCKET_PATH}");
    let (mut stream, _) = listener.accept()?;
    println!("[ctl] reader connected");
    if auto_inject {
        write_frame(&mut stream, CMD_INJECT_CARD, &atr)?;
        println!("[ctl] injected card, ATR {}", hex_of(&atr));
    }

    let mut io = stream.try_clone()?;
    let worker = std::thread::spawn(move || {
        loop {
            match read_frame(&mut io) {
                Ok((IO_TRANSMIT, apdu)) => {
                    println!("[ctl] transmit {} bytes: {}", apdu.len(), hex_of(&apdu));
                    if let Err(error) = write_frame(&mut io, IO_RESP_OK_UNIX, &[0x6D, 0x00]) {
                        println!("[ctl] io write failed: {error}");
                        break;
                    }
                }
                Ok((tag, payload)) => {
                    println!("[ctl] invalid frame tag={tag} len={}", payload.len());
                    break;
                }
                Err(error) => {
                    println!("[ctl] socket closed: {error}");
                    break;
                }
            }
        }
    });

    println!("[ctl] commands: inject | eject | quit");
    for line in std::io::stdin().lock().lines() {
        match line?.trim() {
            "inject" => {
                write_frame(&mut stream, CMD_INJECT_CARD, &atr)?;
                println!("[ctl] injected");
            }
            "eject" => {
                write_frame(&mut stream, CMD_EJECT_CARD, &[])?;
                println!("[ctl] ejected");
            }
            "quit" | "exit" => break,
            "" => {}
            other => println!("[ctl] unknown command: {other}"),
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
    drop(stream);
    worker.join().expect("smartcard lab worker");
    let _ = std::fs::remove_file(SOCKET_PATH);
    Ok(())
}
