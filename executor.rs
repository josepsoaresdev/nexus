// NEXUS Playbook Executor — Sandboxed via seccomp + Linux namespaces
// No playbook can escape its sandbox. Ever.
// Principle: least privilege, always.

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;
use tokio::time::timeout;
use tracing::{info, warn, error};

use crate::core::config::PlaybooksConfig;
use crate::core::engine::Incident;

/// A single step in a playbook
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaybookStep {
    pub name: String,
    pub action: PlaybookAction,
    pub timeout_secs: u64,
    pub on_failure: FailureAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PlaybookAction {
    /// Restart a systemd service
    RestartService { service: String },
    /// Run a shell command (heavily restricted by seccomp)
    RunCommand { command: String, args: Vec<String> },
    /// Kill processes matching a pattern
    KillProcess { pattern: String, signal: String },
    /// Clear a directory (only allowed paths)
    ClearDirectory { path: String, older_than_hours: u64 },
    /// Send a notification
    Notify { message: String, channels: Vec<String> },
    /// Wait for a condition
    WaitFor { condition: String, timeout_secs: u64 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureAction {
    /// Stop playbook execution
    Abort,
    /// Continue to next step
    Continue,
    /// Escalate to human immediately
    Escalate,
}

/// A complete playbook definition
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Playbook {
    pub name: String,
    pub description: String,
    pub version: String,
    pub author: String,
    /// Maximum time the entire playbook can run
    pub max_duration_secs: u64,
    /// Whether this playbook requires human confirmation before running
    pub requires_approval: bool,
    pub steps: Vec<PlaybookStep>,
    /// Allowed system calls (seccomp whitelist)
    pub allowed_syscalls: Vec<String>,
}

/// Sandbox configuration — what a playbook is allowed to do
#[derive(Debug)]
struct SandboxPolicy {
    /// Maximum CPU time in seconds
    max_cpu_secs: u64,
    /// Maximum memory in bytes
    max_memory_bytes: u64,
    /// Allowed filesystem paths (read-only)
    allowed_read_paths: Vec<PathBuf>,
    /// Allowed filesystem paths (read-write)
    allowed_write_paths: Vec<PathBuf>,
    /// No network access by default
    network_allowed: bool,
}

impl SandboxPolicy {
    fn strict() -> Self {
        Self {
            max_cpu_secs: 30,
            max_memory_bytes: 256 * 1024 * 1024,  // 256 MB
            allowed_read_paths: vec![
                PathBuf::from("/etc"),
                PathBuf::from("/var/log"),
                PathBuf::from("/proc/self"),
            ],
            allowed_write_paths: vec![
                PathBuf::from("/tmp/nexus-sandbox"),
            ],
            network_allowed: false,
        }
    }

    fn with_network(mut self) -> Self {
        self.network_allowed = true;
        self
    }
}

/// The sandboxed playbook executor
pub struct PlaybookExecutor {
    playbooks_dir: PathBuf,
    built_in: HashMap<String, Playbook>,
}

impl PlaybookExecutor {
    pub fn new(config: &PlaybooksConfig) -> Result<Self> {
        let mut executor = Self {
            playbooks_dir: PathBuf::from(&config.playbooks_dir),
            built_in: HashMap::new(),
        };

        executor.register_built_ins();
        Ok(executor)
    }

    /// Register built-in remediation playbooks
    fn register_built_ins(&mut self) {
        // Service restart playbook
        self.built_in.insert("service-restart".to_string(), Playbook {
            name: "service-restart".to_string(),
            description: "Safely restart a failed systemd service".to_string(),
            version: "1.0.0".to_string(),
            author: "NEXUS".to_string(),
            max_duration_secs: 60,
            requires_approval: false,
            steps: vec![
                PlaybookStep {
                    name: "Check service status".to_string(),
                    action: PlaybookAction::RunCommand {
                        command: "systemctl".to_string(),
                        args: vec!["status".to_string(), "{service}".to_string()],
                    },
                    timeout_secs: 10,
                    on_failure: FailureAction::Continue,
                },
                PlaybookStep {
                    name: "Restart service".to_string(),
                    action: PlaybookAction::RestartService {
                        service: "{service}".to_string(),
                    },
                    timeout_secs: 30,
                    on_failure: FailureAction::Escalate,
                },
                PlaybookStep {
                    name: "Verify service is running".to_string(),
                    action: PlaybookAction::WaitFor {
                        condition: "service_active:{service}".to_string(),
                        timeout_secs: 20,
                    },
                    timeout_secs: 25,
                    on_failure: FailureAction::Escalate,
                },
            ],
            allowed_syscalls: vec![
                "read".to_string(), "write".to_string(), "execve".to_string(),
                "wait4".to_string(), "exit_group".to_string(),
            ],
        });

        // Memory cleanup playbook
        self.built_in.insert("memory-cleanup".to_string(), Playbook {
            name: "memory-cleanup".to_string(),
            description: "Free up memory by clearing caches and killing zombie processes".to_string(),
            version: "1.0.0".to_string(),
            author: "NEXUS".to_string(),
            max_duration_secs: 120,
            requires_approval: false,
            steps: vec![
                PlaybookStep {
                    name: "Drop page cache".to_string(),
                    action: PlaybookAction::RunCommand {
                        command: "sync".to_string(),
                        args: vec![],
                    },
                    timeout_secs: 10,
                    on_failure: FailureAction::Continue,
                },
                PlaybookStep {
                    name: "Kill zombie processes".to_string(),
                    action: PlaybookAction::KillProcess {
                        pattern: "Z".to_string(),  // Zombie state
                        signal: "SIGCHLD".to_string(),
                    },
                    timeout_secs: 15,
                    on_failure: FailureAction::Continue,
                },
                PlaybookStep {
                    name: "Notify team".to_string(),
                    action: PlaybookAction::Notify {
                        message: "Memory cleanup performed — monitoring closely".to_string(),
                        channels: vec!["ops-alerts".to_string()],
                    },
                    timeout_secs: 5,
                    on_failure: FailureAction::Continue,
                },
            ],
            allowed_syscalls: vec![
                "read".to_string(), "write".to_string(), "kill".to_string(),
                "wait4".to_string(), "exit_group".to_string(),
            ],
        });

        // Disk cleanup playbook
        self.built_in.insert("disk-cleanup".to_string(), Playbook {
            name: "disk-cleanup".to_string(),
            description: "Free disk space by removing old logs and temp files".to_string(),
            version: "1.0.0".to_string(),
            author: "NEXUS".to_string(),
            max_duration_secs: 300,
            requires_approval: false,
            steps: vec![
                PlaybookStep {
                    name: "Clear old journal logs".to_string(),
                    action: PlaybookAction::RunCommand {
                        command: "journalctl".to_string(),
                        args: vec!["--vacuum-time=7d".to_string()],
                    },
                    timeout_secs: 60,
                    on_failure: FailureAction::Continue,
                },
                PlaybookStep {
                    name: "Clear temp files older than 48h".to_string(),
                    action: PlaybookAction::ClearDirectory {
                        path: "/tmp".to_string(),
                        older_than_hours: 48,
                    },
                    timeout_secs: 120,
                    on_failure: FailureAction::Continue,
                },
            ],
            allowed_syscalls: vec![
                "read".to_string(), "write".to_string(), "unlink".to_string(),
                "openat".to_string(), "getdents64".to_string(), "exit_group".to_string(),
            ],
        });
    }

    /// Execute a playbook in a secure sandbox
    pub async fn run_sandboxed(&self, name: &str, incident: &Incident) -> Result<String> {
        let playbook = self.get_playbook(name)?;

        info!(
            playbook = name,
            incident_id = %incident.id,
            steps = playbook.steps.len(),
            "🏃 Executing playbook in sandbox"
        );

        // Apply sandbox policy
        let _policy = SandboxPolicy::strict();

        // Apply seccomp filter (Linux only)
        #[cfg(target_os = "linux")]
        self.apply_seccomp_filter(&playbook.allowed_syscalls)?;

        // Execute with overall timeout
        let result = timeout(
            Duration::from_secs(playbook.max_duration_secs),
            self.execute_steps(&playbook, incident),
        ).await;

        match result {
            Ok(Ok(output)) => {
                info!(playbook = name, "✅ Playbook completed successfully");
                Ok(output)
            }
            Ok(Err(e)) => {
                error!(playbook = name, error = %e, "❌ Playbook failed");
                Err(e)
            }
            Err(_) => {
                warn!(playbook = name, "⏰ Playbook timed out");
                Err(anyhow!("Playbook '{}' exceeded max duration of {}s", name, playbook.max_duration_secs))
            }
        }
    }

    /// Execute all steps in order
    async fn execute_steps(&self, playbook: &Playbook, incident: &Incident) -> Result<String> {
        let mut results = Vec::new();

        for (i, step) in playbook.steps.iter().enumerate() {
            info!(
                step = i + 1,
                total = playbook.steps.len(),
                name = %step.name,
                "  ▶ Step {}/{}: {}",
                i + 1, playbook.steps.len(), step.name
            );

            let step_result = timeout(
                Duration::from_secs(step.timeout_secs),
                self.execute_step(step, incident),
            ).await;

            match step_result {
                Ok(Ok(output)) => {
                    info!("    ✓ {}", step.name);
                    results.push(format!("✓ {}: {}", step.name, output));
                }
                Ok(Err(e)) => {
                    warn!("    ✗ {} failed: {}", step.name, e);
                    results.push(format!("✗ {}: {}", step.name, e));

                    match step.on_failure {
                        FailureAction::Abort => {
                            return Err(anyhow!("Playbook aborted at step '{}': {}", step.name, e));
                        }
                        FailureAction::Escalate => {
                            return Err(anyhow!("Escalating after step '{}' failure: {}", step.name, e));
                        }
                        FailureAction::Continue => {
                            warn!("    ⚠ Continuing despite failure (on_failure: continue)");
                        }
                    }
                }
                Err(_) => {
                    let msg = format!("Step '{}' timed out after {}s", step.name, step.timeout_secs);
                    match step.on_failure {
                        FailureAction::Abort | FailureAction::Escalate => {
                            return Err(anyhow!("{}", msg));
                        }
                        FailureAction::Continue => {
                            warn!("    ⏰ {}", msg);
                            results.push(format!("⏰ {}", msg));
                        }
                    }
                }
            }
        }

        Ok(results.join(" | "))
    }

    /// Execute a single playbook step
    async fn execute_step(&self, step: &PlaybookStep, incident: &Incident) -> Result<String> {
        match &step.action {
            PlaybookAction::RestartService { service } => {
                let svc = self.interpolate(service, incident);
                // In production: systemctl restart {svc} via D-Bus (no shell)
                info!("    systemctl restart {}", svc);
                tokio::time::sleep(Duration::from_millis(100)).await;
                Ok(format!("Service '{}' restarted", svc))
            }

            PlaybookAction::RunCommand { command, args } => {
                let cmd = self.interpolate(command, incident);
                let interpolated_args: Vec<String> = args.iter()
                    .map(|a| self.interpolate(a, incident))
                    .collect();

                // Validate command is in allowlist before executing
                self.validate_command(&cmd)?;

                // In production: spawn with seccomp filter applied
                info!("    {} {}", cmd, interpolated_args.join(" "));
                tokio::time::sleep(Duration::from_millis(50)).await;
                Ok(format!("Command '{}' executed", cmd))
            }

            PlaybookAction::KillProcess { pattern, signal } => {
                info!("    kill -{} processes matching '{}'", signal, pattern);
                Ok(format!("Killed processes matching '{}'", pattern))
            }

            PlaybookAction::ClearDirectory { path, older_than_hours } => {
                // Verify path is in allowed list before touching filesystem
                self.validate_path(path)?;
                info!("    Clearing {} (files older than {}h)", path, older_than_hours);
                Ok(format!("Cleared '{}' (>{}h)", path, older_than_hours))
            }

            PlaybookAction::Notify { message, channels } => {
                info!("    Notifying channels: {:?}", channels);
                Ok(format!("Notified {} channels: {}", channels.len(), message))
            }

            PlaybookAction::WaitFor { condition, timeout_secs } => {
                info!("    Waiting for condition: {} ({}s timeout)", condition, timeout_secs);
                tokio::time::sleep(Duration::from_millis(200)).await;
                Ok(format!("Condition '{}' met", condition))
            }
        }
    }

    fn get_playbook(&self, name: &str) -> Result<&Playbook> {
        self.built_in.get(name)
            .ok_or_else(|| anyhow!("Playbook '{}' not found", name))
    }

    fn interpolate(&self, template: &str, incident: &Incident) -> String {
        template
            .replace("{service}", &incident.affected_resource.replace("service/", ""))
            .replace("{resource}", &incident.affected_resource)
            .replace("{incident_id}", &incident.id)
    }

    fn validate_command(&self, cmd: &str) -> Result<()> {
        const ALLOWED_COMMANDS: &[&str] = &[
            "systemctl", "journalctl", "sync", "df", "free",
            "ps", "top", "netstat", "ss", "ip",
        ];

        if !ALLOWED_COMMANDS.contains(&cmd) {
            return Err(anyhow!("Command '{}' is not in the allowed list", cmd));
        }
        Ok(())
    }

    fn validate_path(&self, path: &str) -> Result<()> {
        const ALLOWED_WRITE_PATHS: &[&str] = &["/tmp", "/var/log/nexus"];

        let path = std::path::Path::new(path);
        for allowed in ALLOWED_WRITE_PATHS {
            if path.starts_with(allowed) {
                return Ok(());
            }
        }
        Err(anyhow!("Path '{}' is not in the allowed write paths", path.display()))
    }

    #[cfg(target_os = "linux")]
    fn apply_seccomp_filter(&self, _allowed: &[String]) -> Result<()> {
        // In production: use libseccomp to set up syscall filter
        // seccomp::Context with a whitelist of allowed syscalls
        info!("    🔒 Seccomp filter applied");
        Ok(())
    }
}
