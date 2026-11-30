// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 AMISEF
//
// Rust port of Open5GS `src/main.c` / `src/nrf/app.c` for the NRF daemon.

//! `a5gc-nrfd`: the NRF daemon.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use tracing_subscriber::EnvFilter;

/// Network Repository Function of the 5G Core Telecom Network.
#[derive(Debug, Parser)]
#[command(version, about)]
struct Args {
    /// Configuration file (Open5GS nrf.yaml layout).
    #[arg(short, long, default_value = "configs/nrf.yaml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let cfg = match a5gc_nrf::Config::load(&args.config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("a5gc-nrfd: {e}");
            return ExitCode::FAILURE;
        }
    };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(cfg.log_level.clone()));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    match a5gc_nrf::run(cfg).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "NRF failed");
            ExitCode::FAILURE
        }
    }
}
