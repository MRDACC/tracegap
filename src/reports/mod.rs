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

/// Renders a `CorrelationReport` in the requested format (terminal output is ANSI-colored).
pub fn render(report: &CorrelationReport, format: OutputFormat) -> Result<String, String> {
    render_with_color(report, format, true)
}

/// Renders a `CorrelationReport`; `color` toggles ANSI escapes in terminal output only.
pub fn render_with_color(
    report: &CorrelationReport,
    format: OutputFormat,
    color: bool,
) -> Result<String, String> {
    render_with_options(
        report,
        format,
        &RenderOptions {
            color,
            ..RenderOptions::default()
        },
    )
}

/// Rendering knobs shared by all output formats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderOptions {
    /// ANSI colors in terminal output.
    pub color: bool,
    /// Policy file SARIF results are located at; defaults to the report sensor's naive policy.
    pub sarif_policy_uri: Option<String>,
}

impl Default for RenderOptions {
    fn default() -> Self {
        Self {
            color: true,
            sarif_policy_uri: None,
        }
    }
}

/// Renders a `CorrelationReport` with explicit options.
pub fn render_with_options(
    report: &CorrelationReport,
    format: OutputFormat,
    options: &RenderOptions,
) -> Result<String, String> {
    match format {
        OutputFormat::Terminal => Ok(terminal::render_with_color(report, options.color)),
        OutputFormat::Json => json::render(report),
        OutputFormat::Sarif => {
            let policy = options
                .sarif_policy_uri
                .as_deref()
                .unwrap_or_else(|| sarif::default_policy_uri(&report.sensor));
            sarif::render_with_policy(report, policy)
        }
    }
}
