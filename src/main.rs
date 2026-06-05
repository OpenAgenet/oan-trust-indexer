// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

mod api;
mod config;
mod domain;
mod event_source;
mod grpc;
mod store;
mod sync;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use tracing::{info, warn};

use crate::api::AppState;
use crate::config::IndexerConfig;
use crate::event_source::build_event_source;
use crate::grpc::SuiGrpcClient;
use crate::store::Store;
use crate::sync::SyncService;

#[derive(Debug, Parser)]
#[command(author, version, about = "OAN on-chain bulletin trust indexer")]
struct Cli {
    #[arg(
        short,
        long,
        env = "OAN_INDEXER_CONFIG",
        default_value = "indexer.toml"
    )]
    config: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    InitConfig,
    SyncOnce,
    Serve,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "oan_trust_indexer=info,tower_http=info".to_string()),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Command::InitConfig => {
            let config = IndexerConfig::default();
            config.write_example(&cli.config)?;
            println!("Wrote {}", cli.config.display());
            Ok(())
        }
        Command::SyncOnce => {
            let config = IndexerConfig::load(&cli.config)?;
            let service = build_sync_service(&config)?;
            let summary = service.sync_once().await?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        Command::Serve => serve(cli.config).await,
    }
}

async fn serve(config_path: PathBuf) -> anyhow::Result<()> {
    let config = IndexerConfig::load(&config_path)?;
    let listen_addr: SocketAddr = config
        .server
        .listen_addr
        .parse()
        .with_context(|| format!("invalid listen_addr: {}", config.server.listen_addr))?;

    let store = Store::open(&config.database.path)?;
    store.migrate()?;
    store.upsert_static_config(
        &config.chain.package_id,
        config.chain.bulletin_object_id.as_deref(),
    )?;

    let shared_store = Arc::new(Mutex::new(store));
    let client = SuiGrpcClient::new(
        config.chain.grpc_endpoint.clone(),
        config.chain.request_timeout_ms,
    )?;
    let event_source = build_event_source(&config, client)?;
    let sync_service = Arc::new(SyncService::new(
        config.clone(),
        event_source,
        Arc::clone(&shared_store),
    ));

    if config.sync.sync_on_start {
        let service = Arc::clone(&sync_service);
        tokio::spawn(async move {
            if let Err(err) = service.sync_once().await {
                warn!(error = %err, "initial sync failed");
            }
        });
    }

    if config.sync.poll_enabled {
        let service = Arc::clone(&sync_service);
        let interval = Duration::from_millis(config.sync.poll_interval_ms);
        tokio::spawn(async move {
            loop {
                if let Err(err) = service.sync_once().await {
                    warn!(error = %err, "poll sync failed");
                }
                tokio::time::sleep(interval).await;
            }
        });
    }

    let app_state = AppState {
        store: shared_store,
        sync_service,
    };
    let app = api::router(app_state)
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http());

    let listener = TcpListener::bind(listen_addr).await?;
    info!(%listen_addr, "oan-trust-indexer listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

fn build_sync_service(config: &IndexerConfig) -> anyhow::Result<SyncService> {
    let store = Store::open(&config.database.path)?;
    store.migrate()?;
    store.upsert_static_config(
        &config.chain.package_id,
        config.chain.bulletin_object_id.as_deref(),
    )?;
    let shared_store = Arc::new(Mutex::new(store));
    let client = SuiGrpcClient::new(
        config.chain.grpc_endpoint.clone(),
        config.chain.request_timeout_ms,
    )?;
    let event_source = build_event_source(config, client)?;
    Ok(SyncService::new(config.clone(), event_source, shared_store))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install terminate signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
