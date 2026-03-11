// NEXUS Core Engine — Autonomous Incident Detection, Diagnosis & Remediation

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::time::{interval, Duration};
use tracing::{info, warn, error, debug};
use uuid::Uuid;

use crate::core::config::NexusConfig;
use crate::security::audit::AuditLogger;
use crate::monitoring::collector::MetricsCollector;
use crate::playbooks::executor::PlaybookExecutor;

/// Severity levels for incidents
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Low => write!(f, "LOW"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// An incident detected by NEXUS
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub severity: Severity,
    pub kind: IncidentKind,
    pub description: String,
    pub affected_resource: String,
    pub auto_remediated: bool,
    pub remediation_result: Option<String>,
    pub context: serde_json::Value,
}

impl Incident {
    pub fn new(severity: Severity, kind: IncidentKind, description: String, resource: String) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            timestamp: chrono::Utc::now(),
            severity,
            kind,
            description,
            affected_resource: resource,
            auto_remediated: false,
            remediation_result: None,
            context: serde_json::Value::Null,
        }
    }
}

/// Types of incidents NEXUS can detect
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IncidentKind {
    ServiceDown,
    HighCpuUsage,
    HighMemoryUsage,
    DiskSpaceCritical,
    NetworkAnomaly,
    SecurityBreach,
    ProcessCrash,
    ConfigDrift,
    PortUnexpectedlyOpen,
    UnauthorizedAccess,
}

impl std::fmt::Display for IncidentKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            IncidentKind::ServiceDown => "SERVICE_DOWN",
            IncidentKind::HighCpuUsage => "HIGH_CPU",
            IncidentKind::HighMemoryUsage => "HIGH_MEMORY",
            IncidentKind::DiskSpaceCritical => "DISK_CRITICAL",
            IncidentKind::NetworkAnomaly => "NETWORK_ANOMALY",
            IncidentKind::SecurityBreach => "SECURITY_BREACH",
            IncidentKind::ProcessCrash => "PROCESS_CRASH",
            IncidentKind::ConfigDrift => "CONFIG_DRIFT",
            IncidentKind::PortUnexpectedlyOpen => "UNEXPECTED_PORT",
            IncidentKind::UnauthorizedAccess => "UNAUTHORIZED_ACCESS",
        };
        write!(f, "{}", s)
    }
}

/// The heart of NEXUS — detects, diagnoses, and remediates
pub struct NexusEngine {
    config: NexusConfig,
    audit: Arc<AuditLogger>,
    metrics: MetricsCollector,
    executor: PlaybookExecutor,
}

impl NexusEngine {
    pub async fn new(config: NexusConfig, audit: Arc<AuditLogger>) -> Result<Self> {
        let metrics = MetricsCollector::new(&config.monitoring)?;
        let executor = PlaybookExecutor::new(&config.playbooks)?;

        Ok(Self { config, audit, metrics, executor })
    }

    /// Main monitoring loop — runs indefinitely
    pub async fn run_monitoring_loop(&self) -> Result<()> {
        let mut ticker = interval(Duration::from_secs(
            self.config.monitoring.interval_secs
        ));

        info!("👁️  Monitoring loop started (interval: {}s)", self.config.monitoring.interval_secs);

        loop {
            ticker.tick().await;
            debug!("Running monitoring cycle...");

            if let Err(e) = self.run_cycle().await {
                error!("Monitoring cycle error: {}", e);
                self.audit.log_error("MONITORING_CYCLE_ERROR", &e.to_string()).await?;
            }
        }
    }

    /// Single monitoring cycle
    async fn run_cycle(&self) -> Result<()> {
        let snapshot = self.metrics.collect().await?;
        let mut incidents = Vec::new();

        // ── CPU Check ──────────────────────────────────────────────────
        if snapshot.cpu_usage > self.config.thresholds.cpu_critical {
            incidents.push(Incident::new(
                Severity::Critical,
                IncidentKind::HighCpuUsage,
                format!("CPU usage at {:.1}% (threshold: {}%)", 
                    snapshot.cpu_usage, self.config.thresholds.cpu_critical),
                "system/cpu".to_string(),
            ));
        } else if snapshot.cpu_usage > self.config.thresholds.cpu_warn {
            incidents.push(Incident::new(
                Severity::High,
                IncidentKind::HighCpuUsage,
                format!("CPU usage at {:.1}%", snapshot.cpu_usage),
                "system/cpu".to_string(),
            ));
        }

        // ── Memory Check ───────────────────────────────────────────────
        let mem_pct = (snapshot.memory_used as f64 / snapshot.memory_total as f64) * 100.0;
        if mem_pct > self.config.thresholds.memory_critical {
            incidents.push(Incident::new(
                Severity::Critical,
                IncidentKind::HighMemoryUsage,
                format!("Memory at {:.1}% ({} MB free)", 
                    mem_pct, 
                    (snapshot.memory_total - snapshot.memory_used) / 1024 / 1024),
                "system/memory".to_string(),
            ));
        }

        // ── Disk Check ─────────────────────────────────────────────────
        for disk in &snapshot.disks {
            let disk_pct = (disk.used as f64 / disk.total as f64) * 100.0;
            if disk_pct > self.config.thresholds.disk_critical {
                incidents.push(Incident::new(
                    Severity::Critical,
                    IncidentKind::DiskSpaceCritical,
                    format!("Disk {} at {:.1}% capacity", disk.mount, disk_pct),
                    format!("disk/{}", disk.mount),
                ));
            }
        }

        // ── Service Health Check ───────────────────────────────────────
        for service in &self.config.monitoring.watch_services {
            if !snapshot.running_services.contains(service) {
                incidents.push(Incident::new(
                    Severity::Critical,
                    IncidentKind::ServiceDown,
                    format!("Service '{}' is not running", service),
                    format!("service/{}", service),
                ));
            }
        }

        // ── Process incidents ──────────────────────────────────────────
        for mut incident in incidents {
            self.handle_incident(&mut incident).await?;
        }

        Ok(())
    }

    /// Handle a detected incident: log → attempt remediation → escalate
    async fn handle_incident(&self, incident: &mut Incident) -> Result<()> {
        warn!(
            incident_id = %incident.id,
            severity = %incident.severity,
            kind = %incident.kind,
            resource = %incident.affected_resource,
            "🚨 Incident detected: {}",
            incident.description
        );

        // Log to immutable audit trail
        self.audit.log_incident(incident).await?;

        // Attempt auto-remediation for non-critical or with playbook
        let playbook_name = self.find_playbook(&incident.kind);

        if let Some(playbook) = playbook_name {
            info!("🔧 Auto-remediating with playbook: {}", playbook);

            match self.executor.run_sandboxed(playbook, incident).await {
                Ok(result) => {
                    incident.auto_remediated = true;
                    incident.remediation_result = Some(result.clone());
                    info!("✅ Auto-remediation successful: {}", result);
                    self.audit.log_remediation(&incident.id, &result, true).await?;
                }
                Err(e) => {
                    error!("❌ Auto-remediation failed: {}", e);
                    self.audit.log_remediation(&incident.id, &e.to_string(), false).await?;
                    self.escalate_to_human(incident).await?;
                }
            }
        } else {
            // No playbook available → escalate immediately
            if incident.severity >= Severity::High {
                self.escalate_to_human(incident).await?;
            }
        }

        Ok(())
    }

    /// Find the right playbook for an incident type
    fn find_playbook(&self, kind: &IncidentKind) -> Option<&str> {
        match kind {
            IncidentKind::ServiceDown => Some("service-restart"),
            IncidentKind::HighCpuUsage => Some("cpu-throttle"),
            IncidentKind::HighMemoryUsage => Some("memory-cleanup"),
            IncidentKind::DiskSpaceCritical => Some("disk-cleanup"),
            IncidentKind::ProcessCrash => Some("process-restart"),
            // Security incidents never auto-remediate — always human escalation
            IncidentKind::SecurityBreach => None,
            IncidentKind::UnauthorizedAccess => None,
            _ => None,
        }
    }

    /// Escalate to human with full context
    async fn escalate_to_human(&self, incident: &Incident) -> Result<()> {
        warn!(
            incident_id = %incident.id,
            "📟 Escalating to human: {}",
            incident.description
        );

        // Send webhook notification with full incident context
        if let Some(webhook_url) = &self.config.notifications.webhook_url {
            let payload = serde_json::json!({
                "nexus_incident": {
                    "id": incident.id,
                    "severity": incident.severity.to_string(),
                    "kind": incident.kind.to_string(),
                    "description": incident.description,
                    "resource": incident.affected_resource,
                    "timestamp": incident.timestamp,
                    "auto_remediated": incident.auto_remediated,
                    "remediation_result": incident.remediation_result,
                    "action_required": true,
                    "dashboard_url": format!(
                        "{}/incidents/{}", 
                        self.config.api.base_url, 
                        incident.id
                    )
                }
            });

            let client = reqwest::Client::new();
            if let Err(e) = client.post(webhook_url).json(&payload).send().await {
                error!("Failed to send webhook notification: {}", e);
            }
        }

        self.audit.log_escalation(&incident.id, "human").await?;
        Ok(())
    }
}
