// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

use crate::config::{EventSourceMode, IndexerConfig};
use crate::domain::{
    EVENT_BULLETIN_INITIALIZED, EVENT_CREDENTIAL_REVOKED, EVENT_GOVERNANCE_EXECUTION,
    SuiEventEnvelope,
};
use crate::grpc::SuiGrpcClient;

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct EventCursor {
    pub tx_digest: String,
    pub event_seq: u64,
    pub graphql_cursor: Option<String>,
}

impl EventCursor {
    pub fn is_empty(&self) -> bool {
        self.tx_digest.is_empty() && self.graphql_cursor.is_none()
    }
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct EventPage {
    pub events: Vec<SuiEventEnvelope>,
    pub next_cursor: Option<EventCursor>,
    pub has_next_page: bool,
    pub latest_checkpoint: Option<u64>,
    pub scanned_checkpoints: u64,
    pub rpc_requests: u64,
    pub source: String,
}

#[async_trait]
pub trait BulletinEventSource: Send + Sync {
    async fn fetch_page(&self, cursor: Option<EventCursor>) -> anyhow::Result<EventPage>;
    async fn latest_checkpoint(&self) -> anyhow::Result<Option<u64>>;
    fn source_name(&self) -> &'static str;
}

pub fn build_event_source(
    config: &IndexerConfig,
    grpc_client: SuiGrpcClient,
) -> anyhow::Result<Arc<dyn BulletinEventSource>> {
    match config.sync.event_source {
        EventSourceMode::EventQuery => Ok(Arc::new(
            GraphQlEventSource::new(config.clone())?.with_grpc(grpc_client),
        )),
        EventSourceMode::CheckpointAudit => Ok(Arc::new(CheckpointAuditEventSource::new(
            config.clone(),
            grpc_client,
        ))),
    }
}

pub struct GraphQlEventSource {
    config: IndexerConfig,
    client: reqwest::Client,
    endpoint: String,
    event_types: Vec<String>,
    emitting_package_ids: Vec<String>,
    grpc_client: Option<SuiGrpcClient>,
}

impl GraphQlEventSource {
    pub fn new(config: IndexerConfig) -> anyhow::Result<Self> {
        let endpoint = config
            .chain
            .event_query_endpoint
            .clone()
            .context("missing event query endpoint")?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(config.chain.request_timeout_ms))
            .build()?;
        let governance_event_package = config
            .chain
            .event_type_package_id()
            .trim_end_matches("::")
            .to_string();
        let revocation_event_package = config
            .chain
            .revocation_event_type_package_id()
            .trim_end_matches("::")
            .to_string();
        let emitting_package_ids = config.chain.emitting_package_ids();
        Ok(Self {
            config,
            client,
            endpoint,
            event_types: vec![
                format!("{governance_event_package}::bulletin::{EVENT_BULLETIN_INITIALIZED}"),
                format!("{governance_event_package}::bulletin::{EVENT_GOVERNANCE_EXECUTION}"),
                format!("{revocation_event_package}::bulletin::{EVENT_CREDENTIAL_REVOKED}"),
            ],
            emitting_package_ids,
            grpc_client: None,
        })
    }

    fn with_grpc(mut self, grpc_client: SuiGrpcClient) -> Self {
        self.grpc_client = Some(grpc_client);
        self
    }

    #[cfg(test)]
    fn event_types(&self) -> &[String] {
        &self.event_types
    }

    async fn query_event_type(
        &self,
        event_type: &str,
        cursor: Option<&str>,
    ) -> anyhow::Result<GraphQlEventConnection> {
        const QUERY: &str = r#"
query OanBulletinEvents($first: Int!, $after: String, $eventType: String!) {
  events(first: $first, after: $after, filter: { type: $eventType }) {
    pageInfo { hasNextPage endCursor }
    nodes {
      sender { address }
      sequenceNumber
      timestamp
      transaction { digest }
      transactionModule { package { address } name fullyQualifiedName }
      contents { json }
    }
  }
}"#;
        let variables = json!({
            "first": self.config.sync.event_page_size,
            "after": cursor,
            "eventType": event_type,
        });
        let response = self
            .client
            .post(&self.endpoint)
            .json(&json!({ "query": QUERY, "variables": variables }))
            .send()
            .await
            .with_context(|| format!("query Sui events failed for {event_type}"))?;
        if !response.status().is_success() {
            bail!("Sui event query returned HTTP {}", response.status());
        }
        let body: GraphQlResponse = response.json().await?;
        if let Some(errors) = &body.errors
            && !errors.is_empty()
        {
            bail!("Sui event query returned GraphQL errors: {errors:?}");
        }
        body.data
            .and_then(|data| data.events)
            .context("Sui event query response missing data.events")
    }
}

#[async_trait]
impl BulletinEventSource for GraphQlEventSource {
    async fn fetch_page(&self, cursor: Option<EventCursor>) -> anyhow::Result<EventPage> {
        let mut page = EventPage {
            source: self.source_name().to_string(),
            ..EventPage::default()
        };
        let cursor_map = cursor
            .as_ref()
            .and_then(|cursor| cursor.graphql_cursor.as_deref())
            .map(parse_graphql_cursor_map)
            .transpose()?
            .unwrap_or_default();
        let mut next_cursor_map = cursor_map.clone();
        for event_type in &self.event_types {
            let after = cursor_map.get(event_type).map(String::as_str);
            let connection = self.query_event_type(event_type, after).await?;
            page.rpc_requests += 1;
            page.has_next_page |= connection.page_info.has_next_page;
            for node in connection.nodes {
                let mut envelope = graph_ql_event_to_envelope(
                    &self.config.chain.package_id,
                    event_type,
                    node,
                    page.events.len() as u64,
                )?;
                let requires_context = envelope.event_type.ends_with(EVENT_CREDENTIAL_REVOKED)
                    || envelope.event_type.ends_with(EVENT_GOVERNANCE_EXECUTION)
                        && envelope
                            .parsed_json
                            .get("event_type")
                            .and_then(parse_u64_json)
                            .is_some_and(|action| matches!(action, 61..=63 | 71..=74));
                if requires_context && let Some(grpc_client) = &self.grpc_client {
                    let context = grpc_client.transaction_context(&envelope.tx_digest).await?;
                    page.rpc_requests += 2;
                    let graph_sender = envelope.raw_json.get("sender").and_then(Value::as_str);
                    let transaction_sender = context.get("sender").and_then(Value::as_str);
                    if graph_sender.is_none() || graph_sender != transaction_sender {
                        bail!(
                            "GraphQL sender does not match transaction sender for {}",
                            envelope.tx_digest
                        );
                    }
                    envelope.checkpoint = context.get("checkpoint").and_then(Value::as_u64);
                    let raw = envelope
                        .raw_json
                        .as_object_mut()
                        .context("event raw JSON must be an object")?;
                    raw.insert("transactionContext".to_string(), context);
                }
                if !self.emitting_package_ids.is_empty()
                    && !self
                        .emitting_package_ids
                        .iter()
                        .any(|id| id == &envelope.package_id)
                {
                    continue;
                }
                page.latest_checkpoint = page.latest_checkpoint.max(envelope.checkpoint);
                page.events.push(envelope);
            }
            if let Some(end_cursor) = connection.page_info.end_cursor {
                next_cursor_map.insert(event_type.clone(), end_cursor);
            }
        }
        page.events.sort_by(|left, right| {
            left.checkpoint
                .cmp(&right.checkpoint)
                .then(left.tx_digest.cmp(&right.tx_digest))
                .then(left.event_seq.cmp(&right.event_seq))
        });
        if !next_cursor_map.is_empty() {
            page.next_cursor = Some(EventCursor {
                tx_digest: page
                    .events
                    .last()
                    .map(|event| event.tx_digest.clone())
                    .unwrap_or_default(),
                event_seq: page.events.last().map(|event| event.event_seq).unwrap_or(0),
                graphql_cursor: Some(serde_json::to_string(&next_cursor_map)?),
            });
        }
        Ok(page)
    }

    async fn latest_checkpoint(&self) -> anyhow::Result<Option<u64>> {
        const QUERY: &str = r#"query { checkpoint { sequenceNumber } }"#;
        let response = self
            .client
            .post(&self.endpoint)
            .json(&json!({ "query": QUERY }))
            .send()
            .await?;
        if !response.status().is_success() {
            return Ok(None);
        }
        let value: Value = response.json().await?;
        Ok(value
            .pointer("/data/checkpoint/sequenceNumber")
            .and_then(parse_u64_json))
    }

    fn source_name(&self) -> &'static str {
        "event_query"
    }
}

pub struct CheckpointAuditEventSource {
    config: IndexerConfig,
    client: SuiGrpcClient,
}

impl CheckpointAuditEventSource {
    pub fn new(config: IndexerConfig, client: SuiGrpcClient) -> Self {
        Self { config, client }
    }
}

#[async_trait]
impl BulletinEventSource for CheckpointAuditEventSource {
    async fn fetch_page(&self, cursor: Option<EventCursor>) -> anyhow::Result<EventPage> {
        let info = self.client.service_info().await?;
        let latest = info
            .checkpoint_height
            .context("gRPC service info missing checkpoint_height")?;
        let start = cursor
            .and_then(|cursor| cursor.tx_digest.parse::<u64>().ok())
            .map(|value| value + 1)
            .or(self.config.chain.start_checkpoint)
            .unwrap_or(latest);
        if start > latest {
            return Ok(EventPage {
                source: self.source_name().to_string(),
                latest_checkpoint: Some(latest),
                ..EventPage::default()
            });
        }
        let max = self
            .config
            .chain
            .checkpoint_batch_size
            .saturating_mul(self.config.sync.max_pages_per_sync);
        let end = latest.min(start.saturating_add(max).saturating_sub(1));
        let workers = self.config.sync.checkpoint_workers.max(1) as usize;
        let semaphore = Arc::new(Semaphore::new(workers));
        let mut handles = Vec::new();
        for checkpoint in start..=end {
            let permit = Arc::clone(&semaphore).acquire_owned().await?;
            let client = self.client.clone();
            let emitting_package_ids = self.config.chain.emitting_package_ids();
            let attempts = self.config.sync.retry_attempts;
            let base_delay = self.config.sync.retry_base_delay_ms;
            let rate_limit = self.config.sync.rate_limit_ms;
            handles.push(tokio::spawn(async move {
                let _permit = permit;
                if rate_limit > 0 {
                    tokio::time::sleep(Duration::from_millis(rate_limit)).await;
                }
                let result = retry_async(attempts, base_delay, || {
                    let client = client.clone();
                    let emitting_package_ids = emitting_package_ids.clone();
                    async move {
                        client
                            .checkpoint_events(&emitting_package_ids, checkpoint)
                            .await
                    }
                })
                .await;
                (checkpoint, result)
            }));
        }

        let mut events = Vec::new();
        for handle in handles {
            let (checkpoint, result) = handle.await?;
            match result {
                Ok(mut checkpoint_events) => {
                    debug!(
                        checkpoint,
                        matched_events = checkpoint_events.len(),
                        "checkpoint audit page fetched"
                    );
                    events.append(&mut checkpoint_events);
                }
                Err(err) => {
                    warn!(checkpoint, error = %err, "checkpoint audit fetch failed");
                    return Err(err);
                }
            }
        }
        events.sort_by(|left, right| {
            left.checkpoint
                .cmp(&right.checkpoint)
                .then(left.tx_digest.cmp(&right.tx_digest))
                .then(left.event_seq.cmp(&right.event_seq))
        });
        info!(
            start_checkpoint = start,
            end_checkpoint = end,
            scanned_checkpoints = end - start + 1,
            matched_events = events.len(),
            "checkpoint audit page completed"
        );
        Ok(EventPage {
            next_cursor: Some(EventCursor {
                tx_digest: end.to_string(),
                event_seq: 0,
                graphql_cursor: None,
            }),
            has_next_page: end < latest,
            latest_checkpoint: Some(latest),
            scanned_checkpoints: end - start + 1,
            rpc_requests: end - start + 1,
            source: self.source_name().to_string(),
            events,
        })
    }

    async fn latest_checkpoint(&self) -> anyhow::Result<Option<u64>> {
        Ok(self.client.service_info().await?.checkpoint_height)
    }

    fn source_name(&self) -> &'static str {
        "checkpoint_audit"
    }
}

async fn retry_async<T, F, Fut>(attempts: u32, base_delay_ms: u64, mut f: F) -> anyhow::Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<T>>,
{
    let attempts = attempts.max(1);
    let mut last_error = None;
    for attempt in 0..attempts {
        match f().await {
            Ok(value) => return Ok(value),
            Err(err) => {
                last_error = Some(err);
                if attempt + 1 < attempts {
                    let delay = base_delay_ms.saturating_mul(1_u64 << attempt.min(10));
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
            }
        }
    }
    Err(last_error.expect("retry attempts are non-zero"))
}

#[derive(Debug, Deserialize)]
struct GraphQlResponse {
    data: Option<GraphQlData>,
    errors: Option<Vec<Value>>,
}

#[derive(Debug, Deserialize)]
struct GraphQlData {
    events: Option<GraphQlEventConnection>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphQlEventConnection {
    page_info: GraphQlPageInfo,
    nodes: Vec<GraphQlEventNode>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphQlPageInfo {
    has_next_page: bool,
    end_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphQlEventNode {
    sender: Option<GraphQlAddress>,
    sequence_number: Option<u64>,
    timestamp: Option<String>,
    transaction: Option<GraphQlTransactionBlock>,
    transaction_module: Option<GraphQlMoveModule>,
    contents: Option<GraphQlContents>,
}

#[derive(Debug, Deserialize)]
struct GraphQlTransactionBlock {
    digest: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphQlMoveModule {
    package: Option<GraphQlMovePackage>,
    name: Option<String>,
    fully_qualified_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphQlMovePackage {
    address: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphQlAddress {
    address: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphQlContents {
    json: Option<Value>,
}

fn graph_ql_event_to_envelope(
    package_id: &str,
    fallback_event_type: &str,
    node: GraphQlEventNode,
    fallback_seq: u64,
) -> anyhow::Result<SuiEventEnvelope> {
    let event_type = fallback_event_type.to_string();
    let tx_digest = node
        .transaction
        .and_then(|value| value.digest)
        .unwrap_or_else(|| format!("graphql-event-{fallback_seq}"));
    let event_seq = node.sequence_number.unwrap_or(fallback_seq);
    let parsed_json = node
        .contents
        .and_then(|contents| contents.json)
        .unwrap_or(Value::Null);
    let timestamp_ms = node.timestamp.as_deref().and_then(parse_timestamp_ms);
    let module_name = node
        .transaction_module
        .as_ref()
        .and_then(|module| module.name.clone());
    let module_fqn = node
        .transaction_module
        .as_ref()
        .and_then(|module| module.fully_qualified_name.clone());
    let module_package = node
        .transaction_module
        .and_then(|module| module.package)
        .and_then(|package| package.address);
    let emitting_package_id = module_package
        .clone()
        .unwrap_or_else(|| package_id.to_string());
    let sender = node.sender.and_then(|sender| sender.address);
    let raw_json = json!({
        "source": "event_query",
        "transactionDigest": tx_digest,
        "eventSeq": event_seq,
        "sender": sender,
        "module": module_name,
        "moduleFullyQualifiedName": module_fqn,
        "modulePackage": module_package,
        "type": event_type,
        "parsedJson": parsed_json,
    });
    Ok(SuiEventEnvelope {
        tx_digest: tx_digest.clone(),
        event_seq,
        package_id: emitting_package_id,
        event_type,
        checkpoint: None,
        timestamp_ms,
        cursor_tx_digest: tx_digest,
        cursor_event_seq: event_seq,
        parsed_json,
        raw_json,
    })
}

fn parse_u64_json(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => number.as_u64(),
        Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

fn parse_timestamp_ms(value: &str) -> Option<u64> {
    chrono::DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|dt| dt.timestamp_millis().max(0) as u64)
}

fn parse_graphql_cursor_map(
    value: &str,
) -> anyhow::Result<std::collections::BTreeMap<String, String>> {
    if value.trim_start().starts_with('{') {
        return Ok(serde_json::from_str(value)?);
    }
    Ok(std::collections::BTreeMap::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::IndexerConfig;

    #[test]
    fn graph_ql_event_source_targets_only_current_bulletin_contract_events() {
        let config = IndexerConfig::default();
        let source = GraphQlEventSource::new(config.clone()).unwrap();
        assert_eq!(
            source.event_types(),
            &[
                format!(
                    "{}::bulletin::BulletinInitializedEvent",
                    config.chain.package_id
                ),
                format!(
                    "{}::bulletin::GovernanceExecutionEvent",
                    config.chain.package_id
                ),
                format!("{}::bulletin::CredentialRevoked", config.chain.package_id),
            ]
        );
    }

    #[test]
    fn graph_ql_event_source_can_use_original_event_type_package_after_upgrade() {
        let mut config = IndexerConfig::default();
        config.chain.package_id = "0x222".to_string();
        config.chain.event_type_package_id = Some("0x111".to_string());
        config.chain.revocation_event_type_package_id = Some("0x222".to_string());
        config.chain.emitting_package_ids = vec!["0x111".to_string(), "0x222".to_string()];
        let source = GraphQlEventSource::new(config).unwrap();
        assert_eq!(
            source.event_types(),
            &[
                "0x111::bulletin::BulletinInitializedEvent".to_string(),
                "0x111::bulletin::GovernanceExecutionEvent".to_string(),
                "0x222::bulletin::CredentialRevoked".to_string(),
            ]
        );
        assert_eq!(
            source.emitting_package_ids,
            vec!["0x111".to_string(), "0x222".to_string()]
        );
    }

    #[test]
    fn graph_ql_event_source_requires_endpoint() {
        let mut config = IndexerConfig::default();
        config.chain.event_query_endpoint = None;
        let err = match GraphQlEventSource::new(config) {
            Ok(_) => panic!("GraphQL event source should reject missing endpoint"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("missing event query endpoint"));
    }

    #[test]
    fn cursor_map_is_backward_compatible_with_legacy_flat_cursor() {
        assert!(parse_graphql_cursor_map("tx-digest").unwrap().is_empty());
        let parsed = parse_graphql_cursor_map(
            r#"{"0x1::bulletin::BulletinInitializedEvent":"a","0x1::bulletin::GovernanceExecutionEvent":"b"}"#,
        )
        .unwrap();
        assert_eq!(
            parsed
                .get("0x1::bulletin::BulletinInitializedEvent")
                .map(String::as_str),
            Some("a")
        );
        assert_eq!(
            parsed
                .get("0x1::bulletin::GovernanceExecutionEvent")
                .map(String::as_str),
            Some("b")
        );
    }

    #[test]
    fn graph_ql_node_conversion_keeps_raw_module_sender_and_timestamp() {
        let node = GraphQlEventNode {
            sender: Some(GraphQlAddress {
                address: Some("0xsender".to_string()),
            }),
            sequence_number: Some(7),
            timestamp: Some("2026-06-04T01:02:03Z".to_string()),
            transaction: Some(GraphQlTransactionBlock {
                digest: Some("tx-digest".to_string()),
            }),
            transaction_module: Some(GraphQlMoveModule {
                package: Some(GraphQlMovePackage {
                    address: Some("0xpackage".to_string()),
                }),
                name: Some("bulletin".to_string()),
                fully_qualified_name: Some("0xpackage::bulletin".to_string()),
            }),
            contents: Some(GraphQlContents {
                json: Some(json!({"event_type": 21})),
            }),
        };

        let envelope = graph_ql_event_to_envelope(
            "0xpackage",
            "0xpackage::bulletin::GovernanceExecutionEvent",
            node,
            0,
        )
        .unwrap();

        assert_eq!(envelope.tx_digest, "tx-digest");
        assert_eq!(envelope.event_seq, 7);
        assert_eq!(envelope.package_id, "0xpackage");
        assert_eq!(envelope.timestamp_ms, Some(1_780_534_923_000));
        assert_eq!(envelope.parsed_json["event_type"], 21);
        assert_eq!(envelope.raw_json["sender"], "0xsender");
        assert_eq!(envelope.raw_json["module"], "bulletin");
        assert_eq!(
            envelope.raw_json["moduleFullyQualifiedName"],
            "0xpackage::bulletin"
        );
    }
}
