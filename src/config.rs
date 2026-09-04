// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use std::fs;
use std::path::Path;

use anyhow::Context;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexerConfig {
    pub chain: ChainConfig,
    pub database: DatabaseConfig,
    pub server: ServerConfig,
    pub sync: SyncConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainConfig {
    pub grpc_endpoint: String,
    pub event_query_endpoint: Option<String>,
    pub package_id: String,
    pub event_type_package_id: Option<String>,
    #[serde(default)]
    pub emitting_package_ids: Vec<String>,
    pub bulletin_object_id: Option<String>,
    pub request_timeout_ms: u64,
    pub checkpoint_batch_size: u64,
    pub start_checkpoint: Option<u64>,
}

impl ChainConfig {
    pub fn event_type_package_id(&self) -> &str {
        self.event_type_package_id
            .as_deref()
            .unwrap_or(&self.package_id)
    }

    pub fn emitting_package_ids(&self) -> Vec<String> {
        if self.emitting_package_ids.is_empty() {
            return vec![self.package_id.clone()];
        }
        self.emitting_package_ids.clone()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseConfig {
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub listen_addr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncConfig {
    pub event_source: EventSourceMode,
    pub poll_enabled: bool,
    pub sync_on_start: bool,
    pub poll_interval_ms: u64,
    pub max_pages_per_sync: u64,
    pub event_page_size: u64,
    pub retry_attempts: u32,
    pub retry_base_delay_ms: u64,
    pub rate_limit_ms: u64,
    pub checkpoint_workers: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EventSourceMode {
    EventQuery,
    CheckpointAudit,
}

impl Default for IndexerConfig {
    fn default() -> Self {
        Self {
            chain: ChainConfig {
                grpc_endpoint: "https://fullnode.mainnet.sui.io".to_string(),
                event_query_endpoint: Some("https://graphql.mainnet.sui.io/graphql".to_string()),
                package_id: "0x1b602d575ddf1ced075f9d2986bfe53cd7d4e59967ec26a0d949009c7b2c9d6c"
                    .to_string(),
                event_type_package_id: None,
                emitting_package_ids: Vec::new(),
                bulletin_object_id: Some(
                    "0xb900fb0dc1ebd58fbc4d0c697d644c861578ed948e26638836e338de0d1a3b46"
                        .to_string(),
                ),
                request_timeout_ms: 15_000,
                checkpoint_batch_size: 5,
                start_checkpoint: Some(282_924_561),
            },
            database: DatabaseConfig {
                path: "data/oan-trust-indexer.sqlite".to_string(),
            },
            server: ServerConfig {
                listen_addr: "127.0.0.1:8088".to_string(),
            },
            sync: SyncConfig {
                event_source: EventSourceMode::EventQuery,
                poll_enabled: true,
                sync_on_start: true,
                poll_interval_ms: 10_000,
                max_pages_per_sync: 2,
                event_page_size: 50,
                retry_attempts: 3,
                retry_base_delay_ms: 500,
                rate_limit_ms: 100,
                checkpoint_workers: 4,
            },
        }
    }
}

impl IndexerConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let content = fs::read_to_string(path)
            .with_context(|| format!("failed to read config file: {}", path.display()))?;
        let config: Self = toml::from_str(&content)
            .with_context(|| format!("failed to parse config file: {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn write_example(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(path, toml::to_string_pretty(self)?)?;
        Ok(())
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        validate_object_id("package_id", &self.chain.package_id)?;
        if let Some(value) = &self.chain.event_type_package_id {
            validate_object_id("event_type_package_id", value)?;
        }
        for (index, value) in self.chain.emitting_package_ids.iter().enumerate() {
            validate_object_id(&format!("emitting_package_ids[{index}]"), value)?;
        }
        if let Some(value) = &self.chain.bulletin_object_id {
            validate_object_id("bulletin_object_id", value)?;
        }
        if self.chain.checkpoint_batch_size == 0 || self.chain.checkpoint_batch_size > 1000 {
            anyhow::bail!("chain.checkpoint_batch_size must be between 1 and 1000");
        }
        if self.sync.max_pages_per_sync == 0 {
            anyhow::bail!("sync.max_pages_per_sync must be greater than zero");
        }
        if self.sync.event_page_size == 0 || self.sync.event_page_size > 1000 {
            anyhow::bail!("sync.event_page_size must be between 1 and 1000");
        }
        if self.sync.checkpoint_workers == 0 || self.sync.checkpoint_workers > 64 {
            anyhow::bail!("sync.checkpoint_workers must be between 1 and 64");
        }
        if self.sync.event_source == EventSourceMode::EventQuery
            && self
                .chain
                .event_query_endpoint
                .as_deref()
                .unwrap_or("")
                .is_empty()
        {
            anyhow::bail!(
                "chain.event_query_endpoint is required when sync.event_source = event_query"
            );
        }
        Ok(())
    }
}

fn validate_object_id(name: &str, value: &str) -> anyhow::Result<()> {
    if !value.starts_with("0x")
        || value.len() < 3
        || !value[2..].chars().all(|c| c.is_ascii_hexdigit())
    {
        anyhow::bail!("{name} must be a Sui object ID");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid_for_event_query_mode() {
        IndexerConfig::default().validate().unwrap();
    }

    #[test]
    fn package_helpers_are_backward_compatible() {
        let mut config = IndexerConfig::default();
        assert_eq!(
            config.chain.event_type_package_id(),
            config.chain.package_id
        );
        assert_eq!(
            config.chain.emitting_package_ids(),
            vec![config.chain.package_id.clone()]
        );

        config.chain.event_type_package_id = Some("0xabc".to_string());
        config.chain.emitting_package_ids = vec!["0xdef".to_string(), "0x123".to_string()];
        assert_eq!(config.chain.event_type_package_id(), "0xabc");
        assert_eq!(
            config.chain.emitting_package_ids(),
            vec!["0xdef".to_string(), "0x123".to_string()]
        );
    }

    #[test]
    fn event_query_mode_requires_endpoint() {
        let mut config = IndexerConfig::default();
        config.chain.event_query_endpoint = None;
        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("event_query_endpoint is required"));

        config.chain.event_query_endpoint = Some(String::new());
        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("event_query_endpoint is required"));
    }

    #[test]
    fn checkpoint_audit_mode_does_not_require_event_query_endpoint() {
        let mut config = IndexerConfig::default();
        config.sync.event_source = EventSourceMode::CheckpointAudit;
        config.chain.event_query_endpoint = None;
        config.validate().unwrap();
    }

    #[test]
    fn validates_batch_page_and_worker_bounds() {
        let mut config = IndexerConfig::default();

        config.chain.checkpoint_batch_size = 0;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("checkpoint_batch_size")
        );
        config.chain.checkpoint_batch_size = 1001;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("checkpoint_batch_size")
        );
        config.chain.checkpoint_batch_size = 1000;

        config.sync.event_page_size = 0;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("event_page_size")
        );
        config.sync.event_page_size = 1001;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("event_page_size")
        );
        config.sync.event_page_size = 1000;

        config.sync.checkpoint_workers = 0;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("checkpoint_workers")
        );
        config.sync.checkpoint_workers = 65;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("checkpoint_workers")
        );
        config.sync.checkpoint_workers = 64;

        config.sync.max_pages_per_sync = 0;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("max_pages_per_sync")
        );
    }

    #[test]
    fn validates_sui_object_id_format() {
        let mut config = IndexerConfig::default();
        config.chain.package_id = "1b602d".to_string();
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("package_id")
        );

        config.chain.package_id = "0xnot-hex".to_string();
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("package_id")
        );

        config.chain.package_id = "0x1b602d".to_string();
        config.chain.bulletin_object_id = Some("object".to_string());
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("bulletin_object_id")
        );

        config.chain.bulletin_object_id = None;
        config.chain.event_type_package_id = Some("bad".to_string());
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("event_type_package_id")
        );

        config.chain.event_type_package_id = None;
        config.chain.emitting_package_ids = vec!["bad".to_string()];
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("emitting_package_ids")
        );
    }
}
