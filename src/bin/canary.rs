// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let mut canary = String::from("none");
    let mut role = String::from("unknown");
    let mut pair = String::from("unknown");

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--canary" if i + 1 < args.len() => {
                canary = args[i + 1].clone();
                i += 2;
            }
            "--role" if i + 1 < args.len() => {
                role = args[i + 1].clone();
                i += 2;
            }
            "--pair" if i + 1 < args.len() => {
                pair = args[i + 1].clone();
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }

    // Benign no-op payload: emit structured marker to stderr/stdout only if requested,
    // keeping stdout clean during orchestrated probe runs.
    if env::var_os("TRACEGAP_CANARY_VERBOSE").is_some() {
        println!("tracegap-canary pair={pair} role={role} canary={canary}");
    }

    ExitCode::SUCCESS
}
