// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use std::fs;
use std::path::Path;

use anyhow::Context;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexerConfig {
    #[serde(default)]
    pub runtime: RuntimeConfig,
    pub chain: ChainConfig,
    pub database: DatabaseConfig,
    pub server: ServerConfig,
    pub sync: SyncConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainConfig {
    pub grpc_endpoint: String,
    pub event_query_endpoint: Option<String>,
    pub package_id: String,
    pub event_type_package_id: Option<String>,
    pub revocation_event_type_package_id: Option<String>,
    #[serde(default)]
    pub emitting_package_ids: Vec<String>,
    pub bulletin_object_id: Option<String>,
    #[serde(default = "default_request_timeout_ms")]
    pub request_timeout_ms: u64,
    #[serde(default = "default_checkpoint_batch_size")]
    pub checkpoint_batch_size: u64,
    pub start_checkpoint: Option<u64>,
}

impl ChainConfig {
    pub fn event_type_package_id(&self) -> &str {
        self.event_type_package_id
            .as_deref()
            .unwrap_or(&self.package_id)
    }

    pub fn revocation_event_type_package_id(&self) -> &str {
        self.revocation_event_type_package_id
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
#[serde(deny_unknown_fields)]
pub struct DatabaseConfig {
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub listen_addr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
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
            runtime: RuntimeConfig::default(),
            chain: ChainConfig {
                grpc_endpoint: "https://fullnode.mainnet.sui.io".to_string(),
                event_query_endpoint: Some("https://graphql.mainnet.sui.io/graphql".to_string()),
                package_id: "0x1b602d575ddf1ced075f9d2986bfe53cd7d4e59967ec26a0d949009c7b2c9d6c"
                    .to_string(),
                event_type_package_id: None,
                revocation_event_type_package_id: None,
                emitting_package_ids: Vec::new(),
                bulletin_object_id: Some(
                    "0xb900fb0dc1ebd58fbc4d0c697d644c861578ed948e26638836e338de0d1a3b46"
                        .to_string(),
                ),
                request_timeout_ms: default_request_timeout_ms(),
                checkpoint_batch_size: default_checkpoint_batch_size(),
                start_checkpoint: Some(282_924_561),
            },
            database: DatabaseConfig {
                path: "data/oan-trust-indexer.sqlite".to_string(),
            },
            server: ServerConfig {
                listen_addr: "127.0.0.1:8088".to_string(),
            },
            sync: SyncConfig::default(),
        }
    }
}

impl IndexerConfig {
    pub fn load_details(path: &Path) -> anyhow::Result<oan_config::Loaded<Self>> {
        let mut loaded = oan_config::load::<Self>(
            path,
            "OAN_INDEXER",
            FIELDS,
            &oan_config::environment(),
            false,
        )?;
        loaded.value.validate()?;
        loaded.value.database.path = oan_config::absolute(Path::new(&loaded.value.database.path))?
            .to_string_lossy()
            .into_owned();
        Ok(loaded)
    }

    pub fn write_example(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, toml::to_string_pretty(self)?)?;
        Ok(())
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        self.runtime.tokio.validate()?;
        oan_config::validate_http_endpoint("chain.grpc_endpoint", &self.chain.grpc_endpoint)?;
        self.server
            .listen_addr
            .parse::<std::net::SocketAddr>()
            .context("invalid server.listen_addr (value hidden)")?;
        if self.database.path.is_empty() {
            anyhow::bail!("database.path is required");
        }
        validate_object_id("package_id", &self.chain.package_id)?;
        if let Some(value) = &self.chain.event_type_package_id {
            validate_object_id("event_type_package_id", value)?;
        }
        if let Some(value) = &self.chain.revocation_event_type_package_id {
            validate_object_id("revocation_event_type_package_id", value)?;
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
        if self.sync.event_source == EventSourceMode::EventQuery {
            oan_config::validate_http_endpoint(
                "chain.event_query_endpoint",
                self.chain
                    .event_query_endpoint
                    .as_deref()
                    .unwrap_or_default(),
            )?;
        }
        Ok(())
    }
}

fn default_request_timeout_ms() -> u64 {
    15_000
}
fn default_checkpoint_batch_size() -> u64 {
    5
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimeConfig {
    pub tokio: oan_config::TokioConfig,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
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
        }
    }
}

const FIELDS: &[oan_config::Field] = &[
    oan_config::Field {
        path: "chain.grpc_endpoint",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "chain.event_query_endpoint",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "chain.package_id",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "chain.event_type_package_id",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "chain.revocation_event_type_package_id",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "chain.emitting_package_ids",
        kind: oan_config::Kind::List,
    },
    oan_config::Field {
        path: "chain.bulletin_object_id",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "chain.request_timeout_ms",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "chain.checkpoint_batch_size",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "chain.start_checkpoint",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "database.path",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "server.listen_addr",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "sync.event_source",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "sync.poll_enabled",
        kind: oan_config::Kind::Bool,
    },
    oan_config::Field {
        path: "sync.sync_on_start",
        kind: oan_config::Kind::Bool,
    },
    oan_config::Field {
        path: "sync.poll_interval_ms",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "sync.max_pages_per_sync",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "sync.event_page_size",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "sync.retry_attempts",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "sync.retry_base_delay_ms",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "sync.rate_limit_ms",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "sync.checkpoint_workers",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "runtime.tokio.worker_threads",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "runtime.tokio.thread_stack_size_mib",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "runtime.tokio.max_blocking_threads",
        kind: oan_config::Kind::U64,
    },
];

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
    fn configuration_defaults_overrides_and_required_chain_identity() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("indexer.toml");
        let text = r#"
[chain]
grpc_endpoint = "https://example.invalid"
event_query_endpoint = "https://example.invalid/graphql"
package_id = "0x123"
[database]
path = "existing.sqlite"
[server]
listen_addr = "127.0.0.1:8088"
[sync]
"#;
        std::fs::write(&path, text).unwrap();
        let env = oan_config::Environment::from([(
            "OAN_INDEXER__SYNC__POLL_INTERVAL_MS".into(),
            "5000".into(),
        )]);
        let loaded =
            oan_config::load::<IndexerConfig>(&path, "OAN_INDEXER", FIELDS, &env, false).unwrap();
        loaded.value.validate().unwrap();
        assert_eq!(loaded.value.sync.poll_interval_ms, 5000);
        assert_eq!(loaded.value.chain.request_timeout_ms, 15000);
        assert_eq!(loaded.value.chain.checkpoint_batch_size, 5);
        assert_eq!(loaded.value.runtime.tokio.thread_stack_size_mib, None);
        assert_eq!(loaded.value.chain.event_type_package_id(), "0x123");
        assert!(!directory.path().join("existing.sqlite").exists());
        std::fs::write(&path, text.replace("package_id = \"0x123\"", "")).unwrap();
        assert!(
            oan_config::load::<IndexerConfig>(&path, "OAN_INDEXER", FIELDS, &env, false).is_err()
        );
    }

    #[test]
    fn default_config_is_valid_for_event_query_mode() {
        IndexerConfig::default().validate().unwrap();
    }

    #[test]
    fn endpoint_validation_is_offline_redacted_and_mode_specific() {
        let mut config = IndexerConfig::default();
        config.chain.grpc_endpoint = "private-secret".into();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("chain.grpc_endpoint"));
        assert!(!error.contains("private-secret"));
        config.chain.grpc_endpoint = "http://127.0.0.1:1".into();
        config.chain.event_query_endpoint = Some("private-secret".into());
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("chain.event_query_endpoint"));
        assert!(!error.contains("private-secret"));
        config.sync.event_source = EventSourceMode::CheckpointAudit;
        config.validate().unwrap();
        config.chain.start_checkpoint = Some(0);
        config.sync.rate_limit_ms = 0;
        config.sync.poll_enabled = false;
        config.validate().unwrap();
    }

    #[test]
    fn all_serialized_fields_have_a_schema_entry() {
        fn walk(value: &serde_json::Value, prefix: &str) {
            if let Some(map) = value.as_object() {
                for (name, value) in map {
                    let path = if prefix.is_empty() {
                        name.clone()
                    } else {
                        format!("{prefix}.{name}")
                    };
                    walk(value, &path);
                }
            } else {
                assert!(
                    FIELDS.iter().any(|field| field.path == prefix),
                    "missing schema: {prefix}"
                );
            }
        }
        walk(&serde_json::to_value(IndexerConfig::default()).unwrap(), "");
    }

    #[test]
    fn package_helpers_are_backward_compatible() {
        let mut config = IndexerConfig::default();
        assert_eq!(
            config.chain.event_type_package_id(),
            config.chain.package_id
        );
        assert_eq!(
            config.chain.revocation_event_type_package_id(),
            config.chain.package_id
        );
        assert_eq!(
            config.chain.emitting_package_ids(),
            vec![config.chain.package_id.clone()]
        );

        config.chain.event_type_package_id = Some("0xabc".to_string());
        config.chain.revocation_event_type_package_id = Some("0x789".to_string());
        config.chain.emitting_package_ids = vec!["0xdef".to_string(), "0x123".to_string()];
        assert_eq!(config.chain.event_type_package_id(), "0xabc");
        assert_eq!(config.chain.revocation_event_type_package_id(), "0x789");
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
        config.chain.revocation_event_type_package_id = Some("bad".to_string());
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("revocation_event_type_package_id")
        );

        config.chain.revocation_event_type_package_id = None;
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
