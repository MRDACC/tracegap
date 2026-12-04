// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use crate::correlator::{CorrelationReport, VisibilityState};
use std::fmt::Write as _;

/// Renders an ANSI-colored visibility matrix suitable for terminal inspection.
pub fn render(report: &CorrelationReport) -> String {
    render_with_color(report, true)
}

/// Renders the visibility matrix, with or without ANSI colors (use `false` for files and pipes).
pub fn render_with_color(report: &CorrelationReport, color: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "TraceGap Differential Visibility Matrix (sensor: {}, events: {})",
        report.sensor, report.total_events_parsed
    );
    let _ = writeln!(
        out,
        "{:<3} {:<10} {:<26} {:<30} {:<17} {:<7}",
        "#", "CATEGORY", "CLASSIC CONTROL", "MODERN VARIANT", "STATUS", "EVENTS"
    );
    let _ = writeln!(out, "{}", "-".repeat(100));

    for finding in &report.findings {
        let status_label = if color {
            colorize_status(finding.status).to_string()
        } else {
            format!("{:<17}", finding.status.to_string())
        };
        let counts = format!("{}/{}", finding.classic_events, finding.modern_events);
        let _ = writeln!(
            out,
            "{:<3} {:<10} {:<26} {:<30} {:<17} {:<7}",
            finding.spec.number,
            finding.spec.category.to_string(),
            truncate(&finding.spec.classic_label, 25),
            truncate(&finding.spec.modern_label, 29),
            status_label,
            counts,
        );
    }

    let _ = writeln!(out, "{}", "-".repeat(100));
    let _ = writeln!(
        out,
        "Summary: DETECTED={}  PARTIAL={}  BLIND_SPOT={}  INVALID_CONTROL={}",
        report.summary.detected,
        report.summary.partial,
        report.summary.blind_spot,
        report.summary.invalid_control
    );

    out
}

fn colorize_status(status: VisibilityState) -> &'static str {
    match status {
        VisibilityState::Detected => "\x1b[32mDETECTED\x1b[0m         ",
        VisibilityState::Partial => "\x1b[33mPARTIAL\x1b[0m          ",
        VisibilityState::BlindSpot => "\x1b[31mBLIND_SPOT\x1b[0m       ",
        VisibilityState::InvalidControl => "\x1b[35mINVALID_CONTROL\x1b[0m  ",
    }
}

fn truncate(s: &str, max_len: usize) -> String {
    if s.chars().count() <= max_len {
        s.to_string()
    } else {
        let mut cut: String = s.chars().take(max_len.saturating_sub(1)).collect();
        cut.push('…');
        cut
    }
}
