// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use crate::correlator::CorrelationReport;

/// Serializes the correlation report as pretty-printed JSON.
pub fn render(report: &CorrelationReport) -> Result<String, String> {
    serde_json::to_string_pretty(report)
        .map(|s| format!("{s}\n"))
        .map_err(|e| format!("failed to serialize JSON report: {e}"))
}
