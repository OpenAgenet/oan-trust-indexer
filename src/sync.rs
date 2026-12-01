// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use tokio::sync::Mutex;
use tracing::info;

use crate::config::IndexerConfig;
use crate::domain::{
    BulletinInitializedEvent, CredentialRevokedEvent, EVENT_BULLETIN_INITIALIZED,
    EVENT_CREDENTIAL_REVOKED, EVENT_GOVERNANCE_EXECUTION, GovernanceExecutionEvent, SubjectStatus,
    SubjectType, SuiEventEnvelope, action_label,
};
use crate::event_source::{BulletinEventSource, EventCursor, EventPage};
use crate::grpc::{parse_string_field, parse_string_vec_field, parse_u8_field, parse_u64_field};
use crate::store::Store;

pub struct SyncService {
    config: IndexerConfig,
    event_source: Arc<dyn BulletinEventSource>,
    store: Arc<Mutex<Store>>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SyncSummary {
    pub source: String,
    pub cursor_before: Option<EventCursor>,
    pub cursor_after: Option<EventCursor>,
    pub latest_checkpoint: Option<u64>,
    pub lag_checkpoints: Option<u64>,
    pub pages_scanned: u64,
    pub scanned_checkpoints: u64,
    pub rpc_requests: u64,
    pub raw_events_written: u64,
    pub decoded_initialization_events: u64,
    pub decoded_governance_events: u64,
    pub decoded_revocation_events: u64,
    pub has_more: bool,
}

impl SyncService {
    pub fn new(
        config: IndexerConfig,
        event_source: Arc<dyn BulletinEventSource>,
        store: Arc<Mutex<Store>>,
    ) -> Self {
        Self {
            config,
            event_source,
            store,
        }
    }

    pub async fn sync_once(&self) -> anyhow::Result<SyncSummary> {
        let cursor_before = {
            let store = self.store.lock().await;
            store.event_cursor()?
        };
        let mut next_cursor = cursor_before.clone();
        let mut latest_checkpoint = self.event_source.latest_checkpoint().await?;
        let mut pages_scanned = 0;
        let mut scanned_checkpoints = 0;
        let mut rpc_requests = 0;
        let mut raw_events_written = 0;
        let mut decoded_initialization_events = 0;
        let mut decoded_governance_events = 0;
        let mut decoded_revocation_events = 0;
        let mut has_more = false;

        for page_index in 0..self.config.sync.max_pages_per_sync {
            let page = self.event_source.fetch_page(next_cursor.clone()).await?;
            pages_scanned += 1;
            scanned_checkpoints += page.scanned_checkpoints;
            rpc_requests += page.rpc_requests;
            latest_checkpoint = latest_checkpoint.or(page.latest_checkpoint);
            has_more = page.has_next_page;
            let applied = self.apply_event_page(&page).await?;
            raw_events_written += applied.raw_events_written;
            decoded_initialization_events += applied.decoded_initialization_events;
            decoded_governance_events += applied.decoded_governance_events;
            decoded_revocation_events += applied.decoded_revocation_events;
            next_cursor = page.next_cursor.clone();
            info!(
                source = %self.event_source.source_name(),
                page = page_index + 1,
                events = page.events.len(),
                raw_events_written = applied.raw_events_written,
                scanned_checkpoints = page.scanned_checkpoints,
                rpc_requests = page.rpc_requests,
                has_next_page = page.has_next_page,
                "event index page completed"
            );
            if !page.has_next_page || page.events.is_empty() {
                break;
            }
        }

        let cursor_after = {
            let store = self.store.lock().await;
            store.event_cursor()?
        };
        let lag_checkpoints = match (latest_checkpoint, cursor_after.as_ref()) {
            (Some(latest), Some(cursor)) => cursor
                .tx_digest
                .parse::<u64>()
                .ok()
                .map(|checkpoint| latest.saturating_sub(checkpoint)),
            _ => None,
        };
        info!(
            source = %self.event_source.source_name(),
            pages_scanned,
            scanned_checkpoints,
            raw_events_written,
            decoded_initialization_events,
            decoded_governance_events,
            decoded_revocation_events,
            rpc_requests,
            lag_checkpoints = ?lag_checkpoints,
            "sync completed"
        );
        Ok(SyncSummary {
            source: self.event_source.source_name().to_string(),
            cursor_before,
            cursor_after,
            latest_checkpoint,
            lag_checkpoints,
            pages_scanned,
            scanned_checkpoints,
            rpc_requests,
            raw_events_written,
            decoded_initialization_events,
            decoded_governance_events,
            decoded_revocation_events,
            has_more,
        })
    }

    async fn apply_event_page(&self, page: &EventPage) -> anyhow::Result<ApplySummary> {
        let now = now_ms();
        let mut initializations = Vec::new();
        let mut governance_events = Vec::new();
        let mut revocations = Vec::new();
        for envelope in &page.events {
            if envelope.event_type.ends_with(EVENT_BULLETIN_INITIALIZED) {
                let event = decode_initialized_event(envelope)?;
                initializations.push((envelope.clone(), event));
            } else if envelope.event_type.ends_with(EVENT_GOVERNANCE_EXECUTION) {
                let event = decode_governance_event(envelope)?;
                governance_events.push((envelope.clone(), event));
            } else if envelope.event_type.ends_with(EVENT_CREDENTIAL_REVOKED) {
                revocations.push((envelope.clone(), decode_credential_revoked_event(envelope)?));
            }
        }
        governance_events.sort_by_key(|item| item.1.sequence);
        let last_processed_checkpoint = page
            .events
            .iter()
            .filter_map(|event| event.checkpoint)
            .max();
        let mut store = self.store.lock().await;
        store.apply_event_page(
            &page.source,
            &page.events,
            &initializations,
            &governance_events,
            &revocations,
            page.next_cursor.as_ref(),
            last_processed_checkpoint,
            now,
        )?;
        Ok(ApplySummary {
            raw_events_written: page.events.len() as u64,
            decoded_initialization_events: initializations.len() as u64,
            decoded_governance_events: governance_events.len() as u64,
            decoded_revocation_events: revocations.len() as u64,
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct ApplySummary {
    raw_events_written: u64,
    decoded_initialization_events: u64,
    decoded_governance_events: u64,
    decoded_revocation_events: u64,
}

fn decode_credential_revoked_event(
    envelope: &SuiEventEnvelope,
) -> anyhow::Result<CredentialRevokedEvent> {
    let json = &envelope.parsed_json;
    let issuer_state_id = parse_string_field(json, "issuer_state_id")?;
    let digest = decode_bytes_field(parse_string_field(json, "credential_id_digest")?);
    if digest.len() != 64 || !digest.bytes().all(|value| value.is_ascii_hexdigit()) {
        anyhow::bail!("invalid credential revocation digest");
    }
    Ok(CredentialRevokedEvent {
        issuer_state_id,
        credential_id_digest: digest.to_ascii_lowercase(),
        issuer_sequence: parse_u64_field(json, "issuer_sequence")?,
    })
}

fn decode_initialized_event(
    envelope: &SuiEventEnvelope,
) -> anyhow::Result<BulletinInitializedEvent> {
    let json = &envelope.parsed_json;
    Ok(BulletinInitializedEvent {
        tx_digest: Some(envelope.tx_digest.clone()),
        event_seq: Some(envelope.event_seq),
        checkpoint: envelope.checkpoint,
        timestamp_ms: envelope.timestamp_ms,
        root_authority_did: decode_text_field(parse_string_field(json, "root_authority_did")?)?,
        meta_admins: parse_string_vec_field(json, "meta_admins")?,
        admins: parse_string_vec_field(json, "admins")?,
        admin_threshold: parse_u64_field(json, "admin_threshold")?,
        publisher: parse_string_field(json, "publisher")?,
        package_address: parse_string_field(json, "package_address")?,
    })
}

fn decode_governance_event(
    envelope: &SuiEventEnvelope,
) -> anyhow::Result<GovernanceExecutionEvent> {
    let json = &envelope.parsed_json;
    let event_type = parse_u8_field(json, "event_type")?;
    let subject_type = parse_u8_field(json, "subject_type")?;
    let subject_status = parse_u8_field(json, "subject_status")?;
    Ok(GovernanceExecutionEvent {
        event_type,
        event_label: action_label(event_type),
        sequence: parse_u64_field(json, "sequence")?,
        root_authority_did: decode_text_field(parse_string_field(json, "root_authority_did")?)?,
        proposal_id: parse_u64_field(json, "proposal_id")?,
        committee_type: parse_u8_field(json, "committee_type")?,
        target_address: parse_string_field(json, "target_address")?,
        subject_did: decode_text_field(parse_string_field(json, "subject_did")?)?,
        subject_type,
        subject_type_label: SubjectType::from_code(subject_type).label(),
        subject_status,
        subject_status_label: SubjectStatus::from_code(subject_status).label(),
        authorized_domains: parse_string_vec_field(json, "authorized_domains")?
            .into_iter()
            .map(decode_text_field)
            .collect::<anyhow::Result<Vec<_>>>()?,
        effective_from_ms: parse_u64_field(json, "effective_from_ms")?,
        expires_at_ms: parse_u64_field(json, "expires_at_ms")?,
        policy_hash: decode_bytes_field(parse_string_field(json, "policy_hash")?),
        metadata_hash: decode_bytes_field(parse_string_field(json, "metadata_hash")?),
        previous_event_digest: decode_bytes_field(parse_string_field(
            json,
            "previous_event_digest",
        )?),
        event_digest: decode_bytes_field(parse_string_field(json, "event_digest")?),
        emitted_at_ms: parse_u64_field(json, "emitted_at_ms")?,
    })
}

fn decode_text_field(value: String) -> anyhow::Result<String> {
    if value.is_empty() || value.starts_with("did:") {
        return Ok(value);
    }
    match BASE64_STANDARD.decode(&value) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(decoded) => Ok(decoded),
            Err(_) => Ok(value),
        },
        Err(_) => Ok(value),
    }
}

fn decode_bytes_field(value: String) -> String {
    if value.is_empty() {
        return value;
    }
    if let Ok(bytes) = BASE64_STANDARD.decode(&value) {
        return hex::encode(bytes);
    }
    value
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use async_trait::async_trait;
    use serde_json::json;
    use tokio::sync::Mutex as TokioMutex;

    use super::*;
    use crate::event_source::{BulletinEventSource, EventCursor, EventPage};

    #[test]
    fn decodes_governance_event_labels() {
        let envelope = SuiEventEnvelope {
            tx_digest: "tx".to_string(),
            event_seq: 0,
            package_id: "0x1".to_string(),
            event_type: "0x1::bulletin::GovernanceExecutionEvent".to_string(),
            checkpoint: Some(1),
            timestamp_ms: Some(1),
            cursor_tx_digest: "tx".to_string(),
            cursor_event_seq: 0,
            parsed_json: json!({
                "event_type": 21,
                "sequence": 1,
                "root_authority_did": "did:oan:root",
                "proposal_id": 1,
                "committee_type": 2,
                "target_address": "0xabc",
                "subject_did": "did:oan:AGRT:test",
                "subject_type": 1,
                "subject_status": 1,
                "authorized_domains": [],
                "effective_from_ms": 10,
                "expires_at_ms": 0,
                "policy_hash": "p",
                "metadata_hash": "m",
                "previous_event_digest": "",
                "event_digest": "e",
                "emitted_at_ms": 10
            }),
            raw_json: json!({}),
        };
        let decoded = decode_governance_event(&envelope).unwrap();
        assert_eq!(decoded.event_label, "registrar_authorize");
        assert_eq!(decoded.subject_type_label, "registrar");
        assert_eq!(decoded.subject_status_label, "active");
    }

    #[test]
    fn decodes_initialized_event_base64_did() {
        let envelope = SuiEventEnvelope {
            tx_digest: "tx".to_string(),
            event_seq: 0,
            package_id: "0x1".to_string(),
            event_type: "0x1::bulletin::BulletinInitializedEvent".to_string(),
            checkpoint: Some(9),
            timestamp_ms: Some(100),
            cursor_tx_digest: "tx".to_string(),
            cursor_event_seq: 0,
            parsed_json: json!({
                "root_authority_did": "ZGlkOm9hbjpBR1JUOnJvb3Q=",
                "meta_admins": ["0x1"],
                "admins": ["0x1"],
                "admin_threshold": 1,
                "publisher": "0x1",
                "package_address": "0x2"
            }),
            raw_json: json!({}),
        };
        let decoded = decode_initialized_event(&envelope).unwrap();
        assert_eq!(decoded.root_authority_did, "did:oan:AGRT:root");
        assert_eq!(decoded.checkpoint, Some(9));
        assert_eq!(decoded.admin_threshold, 1);
    }

    #[test]
    fn decodes_base64_subject_and_domain_fields() {
        let envelope = SuiEventEnvelope {
            tx_digest: "tx".to_string(),
            event_seq: 0,
            package_id: "0x1".to_string(),
            event_type: "0x1::bulletin::GovernanceExecutionEvent".to_string(),
            checkpoint: Some(1),
            timestamp_ms: Some(1),
            cursor_tx_digest: "tx".to_string(),
            cursor_event_seq: 0,
            parsed_json: json!({
                "event_type": 31,
                "sequence": 1,
                "root_authority_did": "ZGlkOm9hbjpyb290",
                "proposal_id": 1,
                "committee_type": 2,
                "target_address": "0xabc",
                "subject_did": "ZGlkOm9hbjpESVNDOmRpc2NvdmVyeQ==",
                "subject_type": 2,
                "subject_status": 1,
                "authorized_domains": ["ZXhhbXBsZS5vcmc="],
                "effective_from_ms": 10,
                "expires_at_ms": 0,
                "policy_hash": "AQID",
                "metadata_hash": "BAUG",
                "previous_event_digest": "",
                "event_digest": "BwgJ",
                "emitted_at_ms": 10
            }),
            raw_json: json!({}),
        };
        let decoded = decode_governance_event(&envelope).unwrap();
        assert_eq!(decoded.root_authority_did, "did:oan:root");
        assert_eq!(decoded.subject_did, "did:oan:DISC:discovery");
        assert_eq!(decoded.authorized_domains, vec!["example.org"]);
        assert_eq!(decoded.policy_hash, "010203");
        assert_eq!(decoded.metadata_hash, "040506");
        assert_eq!(decoded.event_digest, "070809");
    }

    #[test]
    fn decodes_real_mainnet_registrar_authorize_event_shape() {
        let envelope = SuiEventEnvelope {
            tx_digest: "4gjBnwAgaJ9KCC7JNAQVtcDo5ENhxTCYzZcSSy9DG5VB".to_string(),
            event_seq: 0,
            package_id: "0x1b602d575ddf1ced075f9d2986bfe53cd7d4e59967ec26a0d949009c7b2c9d6c"
                .to_string(),
            event_type: "0x1b602d575ddf1ced075f9d2986bfe53cd7d4e59967ec26a0d949009c7b2c9d6c::bulletin::GovernanceExecutionEvent".to_string(),
            checkpoint: Some(282951251),
            timestamp_ms: Some(1780556563822),
            cursor_tx_digest: "4gjBnwAgaJ9KCC7JNAQVtcDo5ENhxTCYzZcSSy9DG5VB".to_string(),
            cursor_event_seq: 0,
            parsed_json: json!({
                "authorized_domains": [],
                "committee_type": 2.0,
                "effective_from_ms": "0",
                "emitted_at_ms": "1780556563657",
                "event_digest": "5pYS2tItehsU8qOQOK0dAk8khJDFOQzf78poKWbRnm0=",
                "event_type": 21.0,
                "expires_at_ms": "0",
                "metadata_hash": "fw8CzZwHZe7jH027+dJdLkgFgY2JtWEInbPoO8096Qk=",
                "policy_hash": "3nXQbfVh5NI0CdLBEEbVT6rGJzLr2YoYo9Kt/XdUEH8=",
                "previous_event_digest": "0k5PryHVICqLAlIqImDOGQ0mmGi51iaNDX4abvEyGmg=",
                "proposal_id": "6",
                "root_authority_did": "ZGlkOm9hbjpBR1JUOmVmNmFjdkxCN2FKMldaVkdtemI1aHk0aHdwdU5ieWgyZTF5ald1Z3JRTHlFQW0=",
                "sequence": "6",
                "subject_did": "ZGlkOm9hbjpJTlJHOkVkaTM1Mkc5Nk03a2dNQjg0ZW5vRUcybWo4QXNEbTN1",
                "subject_status": 1.0,
                "subject_type": 1.0,
                "target_address": "0x50c1bf938eb0621665ea555e2e8a3ac2debd902e47139a54cd42b19c12d2e44c"
            }),
            raw_json: json!({}),
        };
        let decoded = decode_governance_event(&envelope).unwrap();
        assert_eq!(decoded.event_label, "registrar_authorize");
        assert_eq!(decoded.sequence, 6);
        assert_eq!(
            decoded.root_authority_did,
            "did:oan:AGRT:ef6acvLB7aJ2WZVGmzb5hy4hwpuNbyh2e1yjWugrQLyEAm"
        );
        assert_eq!(
            decoded.subject_did,
            "did:oan:INRG:Edi352G96M7kgMB84enoEG2mj8AsDm3u"
        );
        assert_eq!(decoded.subject_type_label, "registrar");
        assert_eq!(decoded.subject_status_label, "active");
        assert_eq!(
            decoded.event_digest,
            "e69612dad22d7a1b14f2a39038ad1d024f248490c5390cdfefca682966d19e6d"
        );
    }

    #[test]
    fn decodes_real_mainnet_discovery_revoke_event_shape() {
        let envelope = SuiEventEnvelope {
            tx_digest: "4KfKV6TXBw5tsqRmP6k9u94yQoNutjmqE7DoFYwQQR63".to_string(),
            event_seq: 0,
            package_id: "0x1b602d575ddf1ced075f9d2986bfe53cd7d4e59967ec26a0d949009c7b2c9d6c"
                .to_string(),
            event_type: "0x1b602d575ddf1ced075f9d2986bfe53cd7d4e59967ec26a0d949009c7b2c9d6c::bulletin::GovernanceExecutionEvent".to_string(),
            checkpoint: Some(282956338),
            timestamp_ms: Some(1780557687037),
            cursor_tx_digest: "4KfKV6TXBw5tsqRmP6k9u94yQoNutjmqE7DoFYwQQR63".to_string(),
            cursor_event_seq: 0,
            parsed_json: json!({
                "authorized_domains": [
                    "Z2VuZXNpcy5vcGVuYWdlbmV0LmxvY2Fs",
                    "b3BlbmFnZW5ldC5sb2NhbA=="
                ],
                "committee_type": 2.0,
                "effective_from_ms": "0",
                "emitted_at_ms": "1780557686942",
                "event_digest": "8Vxjc0rYw4Z0QA7O7BGOYgIfJVCIPiASi3KreQbKfO8=",
                "event_type": 35.0,
                "expires_at_ms": "0",
                "metadata_hash": "btcVyoV3Q3eX0i7D/PgZsxEaAoxPOvWgMB+kZRnfPBM=",
                "policy_hash": "SEYrTw094clLNwyNKeG4T5tagmUkbY6elNSCkTTTsOA=",
                "previous_event_digest": "8vvuzKdrAysSPLmnmDOGps9XVQJ6f+Rpd+0Xi5+Se6Q=",
                "proposal_id": "15",
                "root_authority_did": "ZGlkOm9hbjpBR1JUOmVmNmFjdkxCN2FKMldaVkdtemI1aHk0aHdwdU5ieWgyZTF5ald1Z3JRTHlFQW0=",
                "sequence": "15",
                "subject_did": "ZGlkOm9hbjpESVNDOmdlbmVzaXMtZGlzY292ZXJ5LTI=",
                "subject_status": 3.0,
                "subject_type": 2.0,
                "target_address": "0x4726dee78f1446c6a20b928cf11e11cbbfc478460b7535438d22680f6c8dbb5d"
            }),
            raw_json: json!({}),
        };
        let decoded = decode_governance_event(&envelope).unwrap();
        assert_eq!(decoded.event_label, "discovery_revoke");
        assert_eq!(decoded.sequence, 15);
        assert_eq!(decoded.subject_did, "did:oan:DISC:genesis-discovery-2");
        assert_eq!(decoded.subject_type_label, "discovery");
        assert_eq!(decoded.subject_status_label, "revoked");
        assert_eq!(
            decoded.authorized_domains,
            vec!["genesis.openagenet.local", "openagenet.local"]
        );
        assert_eq!(
            decoded.event_digest,
            "f15c63734ad8c38674400eceec118e62021f2550883e20128b72ab7906ca7cef"
        );
    }

    #[test]
    fn decodes_credential_revocation_with_canonical_digest() {
        let mut envelope = governance_envelope(1, "", "digest");
        envelope.event_type = "0xpackage::bulletin::CredentialRevoked".to_string();
        envelope.parsed_json = json!({
            "issuer_state_id":"0xstate",
            "credential_id_digest":BASE64_STANDARD.encode([0x22_u8; 32]),
            "issuer_sequence":"7"
        });
        let event = decode_credential_revoked_event(&envelope).unwrap();
        assert_eq!(event.issuer_state_id, "0xstate");
        assert_eq!(event.credential_id_digest, "22".repeat(32));
        assert_eq!(event.issuer_sequence, 7);
    }

    struct MockEventSource {
        pages: TokioMutex<VecDeque<EventPage>>,
        seen_cursors: TokioMutex<Vec<Option<EventCursor>>>,
    }

    impl MockEventSource {
        fn new(pages: Vec<EventPage>) -> Self {
            Self {
                pages: TokioMutex::new(VecDeque::from(pages)),
                seen_cursors: TokioMutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl BulletinEventSource for MockEventSource {
        async fn fetch_page(&self, cursor: Option<EventCursor>) -> anyhow::Result<EventPage> {
            self.seen_cursors.lock().await.push(cursor);
            Ok(self.pages.lock().await.pop_front().unwrap_or(EventPage {
                source: self.source_name().to_string(),
                ..EventPage::default()
            }))
        }

        async fn latest_checkpoint(&self) -> anyhow::Result<Option<u64>> {
            Ok(Some(20))
        }

        fn source_name(&self) -> &'static str {
            "mock_event_query"
        }
    }

    fn governance_envelope(sequence: u64, previous: &str, digest: &str) -> SuiEventEnvelope {
        SuiEventEnvelope {
            tx_digest: format!("tx-{sequence}"),
            event_seq: 0,
            package_id: "0xpackage".to_string(),
            event_type: "0xpackage::bulletin::GovernanceExecutionEvent".to_string(),
            checkpoint: Some(sequence),
            timestamp_ms: Some(1000 + sequence),
            cursor_tx_digest: format!("tx-{sequence}"),
            cursor_event_seq: 0,
            parsed_json: json!({
                "event_type": 21,
                "sequence": sequence,
                "root_authority_did": "did:oan:AGRT:test",
                "proposal_id": sequence,
                "committee_type": 2,
                "target_address": "0xabc",
                "subject_did": format!("did:oan:INRG:{sequence}"),
                "subject_type": 1,
                "subject_status": 1,
                "authorized_domains": [],
                "effective_from_ms": 0,
                "expires_at_ms": 0,
                "policy_hash": "policy",
                "metadata_hash": "metadata",
                "previous_event_digest": previous,
                "event_digest": digest,
                "emitted_at_ms": 1000 + sequence
            }),
            raw_json: json!({}),
        }
    }

    #[tokio::test]
    async fn sync_pages_persist_events_projection_and_cursor_transactionally() {
        let store = Store::open_in_memory().unwrap();
        store.migrate().unwrap();
        store
            .upsert_static_config("0xpackage", Some("0xbulletin"))
            .unwrap();
        let shared_store = Arc::new(Mutex::new(store));
        let page1_cursor = EventCursor {
            tx_digest: "tx-1".to_string(),
            event_seq: 0,
            graphql_cursor: Some("cursor-1".to_string()),
        };
        let page2_cursor = EventCursor {
            tx_digest: "tx-2".to_string(),
            event_seq: 0,
            graphql_cursor: Some("cursor-2".to_string()),
        };
        let source = Arc::new(MockEventSource::new(vec![
            EventPage {
                events: vec![governance_envelope(1, "", "d1")],
                next_cursor: Some(page1_cursor.clone()),
                has_next_page: true,
                latest_checkpoint: Some(20),
                scanned_checkpoints: 0,
                rpc_requests: 1,
                source: "mock_event_query".to_string(),
            },
            EventPage {
                events: vec![governance_envelope(2, "d1", "d2")],
                next_cursor: Some(page2_cursor.clone()),
                has_next_page: false,
                latest_checkpoint: Some(20),
                scanned_checkpoints: 0,
                rpc_requests: 1,
                source: "mock_event_query".to_string(),
            },
        ]));
        let mut config = IndexerConfig::default();
        config.sync.max_pages_per_sync = 2;
        let service = SyncService::new(config, source.clone(), Arc::clone(&shared_store));

        let summary = service.sync_once().await.unwrap();
        assert_eq!(summary.pages_scanned, 2);
        assert_eq!(summary.raw_events_written, 2);
        assert_eq!(summary.decoded_governance_events, 2);
        assert_eq!(summary.cursor_after, Some(page2_cursor));
        assert_eq!(summary.lag_checkpoints, None);

        let store = shared_store.lock().await;
        let status = store.status().unwrap();
        assert_eq!(status.event_cursor_graphql.as_deref(), Some("cursor-2"));
        assert_eq!(status.event_source.as_deref(), Some("mock_event_query"));
        assert_eq!(store.summary().unwrap().active_registrar_count, 2);
        assert_eq!(store.raw_events(10).unwrap().len(), 2);
        drop(store);

        let seen = source.seen_cursors.lock().await.clone();
        assert_eq!(seen[0], None);
        assert_eq!(seen[1], Some(page1_cursor));
    }

    #[tokio::test]
    async fn sync_once_resumes_from_persisted_cursor_across_calls() {
        let store = Store::open_in_memory().unwrap();
        store.migrate().unwrap();
        store
            .upsert_static_config("0xpackage", Some("0xbulletin"))
            .unwrap();
        let shared_store = Arc::new(Mutex::new(store));
        let page1_cursor = EventCursor {
            tx_digest: "tx-1".to_string(),
            event_seq: 0,
            graphql_cursor: Some("cursor-1".to_string()),
        };
        let page2_cursor = EventCursor {
            tx_digest: "tx-2".to_string(),
            event_seq: 0,
            graphql_cursor: Some("cursor-2".to_string()),
        };
        let source = Arc::new(MockEventSource::new(vec![
            EventPage {
                events: vec![governance_envelope(1, "", "d1")],
                next_cursor: Some(page1_cursor.clone()),
                has_next_page: true,
                latest_checkpoint: Some(20),
                scanned_checkpoints: 0,
                rpc_requests: 1,
                source: "mock_event_query".to_string(),
            },
            EventPage {
                events: vec![governance_envelope(2, "d1", "d2")],
                next_cursor: Some(page2_cursor.clone()),
                has_next_page: false,
                latest_checkpoint: Some(20),
                scanned_checkpoints: 0,
                rpc_requests: 1,
                source: "mock_event_query".to_string(),
            },
        ]));
        let mut config = IndexerConfig::default();
        config.sync.max_pages_per_sync = 1;
        let service = SyncService::new(config, source.clone(), Arc::clone(&shared_store));

        let first = service.sync_once().await.unwrap();
        assert_eq!(first.pages_scanned, 1);
        assert_eq!(first.cursor_before, None);
        assert_eq!(first.cursor_after, Some(page1_cursor.clone()));
        assert!(first.has_more);

        let second = service.sync_once().await.unwrap();
        assert_eq!(second.pages_scanned, 1);
        assert_eq!(second.cursor_before, Some(page1_cursor.clone()));
        assert_eq!(second.cursor_after, Some(page2_cursor));
        assert!(!second.has_more);

        let store = shared_store.lock().await;
        assert_eq!(store.summary().unwrap().active_registrar_count, 2);
        drop(store);

        let seen = source.seen_cursors.lock().await.clone();
        assert_eq!(seen, vec![None, Some(page1_cursor)]);
    }
}
