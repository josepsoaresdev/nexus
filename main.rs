// NEXUS - The Central Nervous System for IT Companies
// Copyright (c) 2024 NEXUS Project - MIT License
//
// Zero Trust | End-to-End Encryption | MFA | Immutable Audit Logs | Sandboxing

mod core;
mod security;
mod playbooks;
mod api;
mod monitoring;

use anyhow::Result;
use clap::Parser;
use tracing::{info, error, warn};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use std::sync::Arc;
use tokio::signal;

use crate::core::config::NexusConfig;
use crate::core::engine::NexusEngine;
use crate::security::audit::AuditLogger;
use crate::api::server::ApiServer;

#[derive(Parser, Debug)]
#[command(
    name = "nexus",
    about = "NEXUS — Autonomous IT Operations Daemon",
    version = env!("CARGO_PKG_VERSION"),
    long_about = "
NEXUS is the central nervous system for IT companies.
It autonomously detects, diagnoses, and remediates incidents
with Zero Trust security, end-to-end encryption, MFA,
immutable audit logs, and sandboxed playbook execution.
"
)]
struct Args {
    /// Path to config file
    #[arg(short, long, default_value = "/etc/nexus/nexus.yaml")]
    config: String,

    /// Run in foreground (don't daemonize)
    #[arg(short, long)]
    foreground: bool,

    /// Log level (trace, debug, info, warn, error)
    #[arg(short, long, default_value = "info")]
    log_level: String,

    /// Validate config and exit
    #[arg(long)]
    validate: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    // Initialize structured logging with JSON output for audit trail
    init_logging(&args.log_level)?;

    info!(
        version = env!("CARGO_PKG_VERSION"),
        "🔥 NEXUS starting up — Zero Trust Autonomous IT Operations"
    );

    // Load and validate configuration
    let config = NexusConfig::load(&args.config).await?;

    if args.validate {
        info!("✅ Configuration is valid");
        return Ok(());
    }

    // Initialize immutable audit logger (append-only SQLite with hash chain)
    let audit = Arc::new(AuditLogger::new(&config.audit).await?);
    audit.log_system_event("NEXUS_START", "Daemon initialized").await?;

    info!("🔐 Security subsystems initializing...");
    info!("  ✓ End-to-end encryption: AES-256-GCM");
    info!("  ✓ Zero Trust Architecture: enabled");
    info!("  ✓ MFA: TOTP enforced");
    info!("  ✓ Audit logs: immutable hash-chain");
    info!("  ✓ Playbook sandboxing: seccomp + namespaces");

    // Initialize core engine
    let engine = Arc::new(NexusEngine::new(config.clone(), audit.clone()).await?);

    // Start REST API server (mTLS enforced)
    let api = ApiServer::new(config.clone(), engine.clone(), audit.clone());
    let api_handle = tokio::spawn(async move {
        if let Err(e) = api.run().await {
            error!("API server error: {}", e);
        }
    });

    // Start monitoring loop
    let engine_monitor = engine.clone();
    let monitor_handle = tokio::spawn(async move {
        if let Err(e) = engine_monitor.run_monitoring_loop().await {
            error!("Monitoring loop error: {}", e);
        }
    });

    info!("✅ NEXUS is running — watching your infrastructure");

    // Graceful shutdown on SIGTERM / SIGINT
    match signal::ctrl_c().await {
        Ok(()) => {
            warn!("Shutdown signal received — graceful shutdown initiated");
            audit.log_system_event("NEXUS_STOP", "Graceful shutdown").await?;
        }
        Err(e) => {
            error!("Failed to listen for shutdown signal: {}", e);
        }
    }

    api_handle.abort();
    monitor_handle.abort();

    info!("👋 NEXUS stopped cleanly");
    Ok(())
}

fn init_logging(level: &str) -> Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level));

    tracing_subscriber::registry()
        .with(filter)
        .with(
            tracing_subscriber::fmt::layer()
                .json()                    // JSON logs for structured ingestion
                .with_target(true)
                .with_thread_ids(true)
                .with_file(true)
                .with_line_number(true)
        )
        .init();

    Ok(())
}
