// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use crate::correlator::{CorrelationReport, VisibilityState};
use crate::probes::ProbeCategory;
use serde::Serialize;

/// Default repository-relative policy file a gap is reported against for Tetragon (must exist so
/// code scanning can link it). Use [`default_policy_uri`] to pick the sensor's naive policy, or
/// override with [`render_with_policy`].
pub const DEFAULT_POLICY_URI: &str = "policies/naive/syscall-naive-policy.yaml";

/// Default repository-relative naive policy file for `sensor`.
pub fn default_policy_uri(sensor: &str) -> &'static str {
    match sensor {
        "falco" => "policies/falco/naive.yaml",
        "auditd" => "policies/auditd/naive.rules",
        _ => DEFAULT_POLICY_URI,
    }
}

const SARIF_SCHEMA: &str = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";

#[derive(Serialize)]
struct SarifLog<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun<'a>>,
}

#[derive(Serialize)]
struct SarifRun<'a> {
    tool: SarifTool<'a>,
    results: Vec<SarifResult>,
}

#[derive(Serialize)]
struct SarifTool<'a> {
    driver: SarifDriver<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver<'a> {
    name: &'static str,
    version: &'static str,
    information_uri: &'a str,
    rules: Vec<SarifRule>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule {
    id: String,
    name: String,
    short_description: SarifMessage,
    full_description: SarifMessage,
    default_configuration: SarifRuleConfig,
}

#[derive(Serialize)]
struct SarifRuleConfig {
    level: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: String,
    level: &'static str,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
    properties: SarifProperties,
}

#[derive(Serialize)]
struct SarifMessage {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
}

#[derive(Serialize)]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifProperties {
    sensor: String,
    category: String,
    status: VisibilityState,
    classic_events: usize,
    modern_events: usize,
    classic_hooks: Vec<String>,
    modern_hooks: Vec<String>,
}

/// Exports the correlation report as SARIF v2.1.0 for GitHub Code Scanning / Security tab.
pub fn render(report: &CorrelationReport) -> Result<String, String> {
    render_with_policy(report, default_policy_uri(&report.sensor))
}

/// Exports SARIF with every result located at `policy_uri` (the policy that should close the gap).
pub fn render_with_policy(report: &CorrelationReport, policy_uri: &str) -> Result<String, String> {
    let mut rules = Vec::with_capacity(report.findings.len());
    let mut results = Vec::new();

    for finding in &report.findings {
        let rule_id = format!(
            "TRACEGAP-{:03}-{}",
            finding.spec.number,
            finding.spec.id.to_uppercase()
        );
        rules.push(SarifRule {
            id: rule_id.clone(),
            name: format!(
                "{}{}VisibilityGap",
                rule_name_prefix(finding.spec.category),
                capitalize(&finding.spec.id)
            ),
            short_description: SarifMessage {
                text: format!(
                    "{}: {} vs {}",
                    finding.spec.category, finding.spec.classic_label, finding.spec.modern_label
                ),
            },
            full_description: SarifMessage {
                text: finding.spec.visibility_risk.clone(),
            },
            default_configuration: SarifRuleConfig { level: "error" },
        });

        let level = match finding.status {
            VisibilityState::BlindSpot => "error",
            VisibilityState::Partial => "warning",
            VisibilityState::InvalidControl => "note",
            VisibilityState::Detected => continue,
        };

        results.push(SarifResult {
            rule_id,
            level,
            message: SarifMessage {
                text: format!(
                    "[{}] {} ({} vs {}): {}",
                    finding.status,
                    finding.spec.category,
                    finding.spec.classic_label,
                    finding.spec.modern_label,
                    finding.rationale
                ),
            },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation {
                        uri: policy_uri.to_string(),
                    },
                },
            }],
            properties: SarifProperties {
                sensor: report.sensor.clone(),
                category: finding.spec.category.to_string(),
                status: finding.status,
                classic_events: finding.classic_events,
                modern_events: finding.modern_events,
                classic_hooks: finding.classic_hooks.clone(),
                modern_hooks: finding.modern_hooks.clone(),
            },
        });
    }

    let sarif = SarifLog {
        schema: SARIF_SCHEMA,
        version: "2.1.0",
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "TraceGap",
                    version: env!("CARGO_PKG_VERSION"),
                    information_uri: env!("CARGO_PKG_REPOSITORY"),
                    rules,
                },
            },
            results,
        }],
    };

    serde_json::to_string_pretty(&sarif)
        .map(|s| format!("{s}\n"))
        .map_err(|e| format!("failed to serialize SARIF report: {e}"))
}

/// SARIF rule names should be identifier-like (no spaces or slashes, unlike "File I/O").
fn rule_name_prefix(category: ProbeCategory) -> &'static str {
    match category {
        ProbeCategory::Execution => "Execution",
        ProbeCategory::FileIo => "FileIo",
        ProbeCategory::Network => "Network",
        ProbeCategory::Memory => "Memory",
        ProbeCategory::Process => "Process",
    }
}

fn capitalize(id: &str) -> String {
    let mut chars = id.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_ascii_uppercase().to_string() + chars.as_str()
    })
}
