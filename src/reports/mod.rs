// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

pub mod json;
pub mod sarif;
pub mod terminal;

use crate::correlator::CorrelationReport;
use clap::ValueEnum;

/// Output formats supported by TraceGap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Terminal,
    Json,
    Sarif,
}

/// Renders a `CorrelationReport` in the requested format.
pub fn render(report: &CorrelationReport, format: OutputFormat) -> Result<String, String> {
    match format {
        OutputFormat::Terminal => Ok(terminal::render(report)),
        OutputFormat::Json => json::render(report),
        OutputFormat::Sarif => sarif::render(report),
    }
}
