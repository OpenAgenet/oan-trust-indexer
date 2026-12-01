// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use std::path::Path;

use anyhow::Context;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::domain::{
    BulletinInitializedEvent, CredentialRevocationRecord, CredentialRevokedEvent,
    GovernanceExecutionEvent, RawEventRecord, RevocationCheck, RevocationHealthSummary,
    SubjectState, SubjectStatus, SubjectType, SuiEventEnvelope, TrustSummary,
};
use crate::event_source::EventCursor;

const ACTION_ROOT_DID_ROTATE: u8 = 51;
const ACTION_ROOT_REVOCATION_ADDRESS_SET: u8 = 61;
const ACTION_ROOT_REVOCATION_ADDRESS_DISABLE: u8 = 62;
const ACTION_ROOT_ISSUER_STATE_CREATE: u8 = 63;
const ACTION_ISSUER_ROOT_PROXY: u8 = 71;
const ACTION_ISSUER_ROOT_OR_ISSUER: u8 = 72;
const ACTION_ISSUER_DIRECT: u8 = 73;
const ACTION_ISSUER_REVOCATION_DISABLE: u8 = 74;
const ZERO_ADDRESS: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";

pub struct Store {
    conn: Connection,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IndexerStatus {
    pub package_id: Option<String>,
    pub bulletin_object_id: Option<String>,
    pub last_processed_checkpoint: Option<u64>,
    pub event_cursor_tx_digest: Option<String>,
    pub event_cursor_event_seq: Option<u64>,
    pub event_cursor_graphql: Option<String>,
    pub event_source: Option<String>,
    pub latest_sequence: Option<u64>,
    pub latest_event_digest: Option<String>,
    pub root_authority_did: Option<String>,
    pub sequence_gap_detected: bool,
    pub digest_gap_detected: bool,
    pub last_sync_at_ms: Option<u64>,
}

impl Store {
    #[cfg(test)]
    pub fn open_in_memory() -> anyhow::Result<Self> {
        let conn = Connection::open_in_memory()?;
        Ok(Self { conn })
    }

    pub fn open(path: &str) -> anyhow::Result<Self> {
        if let Some(parent) = Path::new(path).parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn =
            Connection::open(path).with_context(|| format!("failed to open sqlite db: {path}"))?;
        Ok(Self { conn })
    }

    pub fn migrate(&self) -> anyhow::Result<()> {
        self.conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS indexer_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                package_id TEXT,
                bulletin_object_id TEXT,
                last_processed_checkpoint INTEGER,
                event_cursor_tx_digest TEXT,
                event_cursor_event_seq INTEGER,
                event_cursor_graphql TEXT,
                event_source TEXT,
                latest_sequence INTEGER,
                latest_event_digest TEXT,
                root_authority_did TEXT,
                sequence_gap_detected INTEGER NOT NULL DEFAULT 0,
                digest_gap_detected INTEGER NOT NULL DEFAULT 0,
                last_sync_at_ms INTEGER
            );

            INSERT OR IGNORE INTO indexer_state (id) VALUES (1);

            CREATE TABLE IF NOT EXISTS raw_events (
                tx_digest TEXT NOT NULL,
                event_seq INTEGER NOT NULL,
                checkpoint INTEGER,
                package_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                timestamp_ms INTEGER,
                raw_json TEXT NOT NULL,
                PRIMARY KEY (tx_digest, event_seq)
            );

            CREATE TABLE IF NOT EXISTS bulletin_initializations (
                tx_digest TEXT NOT NULL,
                event_seq INTEGER NOT NULL,
                root_authority_did TEXT NOT NULL,
                meta_admins_json TEXT NOT NULL,
                admins_json TEXT NOT NULL,
                admin_threshold INTEGER NOT NULL,
                publisher TEXT NOT NULL,
                package_address TEXT NOT NULL,
                checkpoint INTEGER,
                timestamp_ms INTEGER,
                PRIMARY KEY (tx_digest, event_seq)
            );

            CREATE TABLE IF NOT EXISTS governance_events (
                sequence INTEGER PRIMARY KEY,
                tx_digest TEXT NOT NULL,
                event_seq INTEGER NOT NULL,
                event_type INTEGER NOT NULL,
                event_label TEXT NOT NULL,
                root_authority_did TEXT NOT NULL,
                proposal_id INTEGER NOT NULL,
                committee_type INTEGER NOT NULL,
                target_address TEXT NOT NULL,
                subject_did TEXT NOT NULL,
                subject_type INTEGER NOT NULL,
                subject_type_label TEXT NOT NULL,
                subject_status INTEGER NOT NULL,
                subject_status_label TEXT NOT NULL,
                authorized_domains_json TEXT NOT NULL,
                effective_from_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                policy_hash TEXT NOT NULL,
                metadata_hash TEXT NOT NULL,
                previous_event_digest TEXT NOT NULL,
                event_digest TEXT NOT NULL,
                emitted_at_ms INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_governance_events_subject_time
                ON governance_events(subject_type, subject_did, emitted_at_ms DESC, sequence DESC);

            CREATE TABLE IF NOT EXISTS subject_states (
                subject_type INTEGER NOT NULL,
                subject_did TEXT NOT NULL,
                subject_type_label TEXT NOT NULL,
                status INTEGER NOT NULL,
                status_label TEXT NOT NULL,
                authorized_domains_json TEXT NOT NULL,
                policy_hash TEXT NOT NULL,
                metadata_hash TEXT NOT NULL,
                effective_from_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                version INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                last_sequence INTEGER NOT NULL,
                last_event_digest TEXT NOT NULL,
                PRIMARY KEY (subject_type, subject_did)
            );

            CREATE TABLE IF NOT EXISTS revocation_global_configs (
                governance_sequence INTEGER PRIMARY KEY,
                checkpoint INTEGER NOT NULL,
                transaction_index INTEGER NOT NULL,
                event_seq INTEGER NOT NULL,
                root_publish_address TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                tx_digest TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS issuer_revocation_states (
                issuer_state_id TEXT PRIMARY KEY,
                issuer_did TEXT NOT NULL,
                issuer_key TEXT NOT NULL,
                subject_type INTEGER NOT NULL,
                authorization_version INTEGER NOT NULL,
                bulletin_id TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                publish_mode INTEGER NOT NULL,
                issuer_publish_address TEXT NOT NULL,
                config_version INTEGER NOT NULL,
                last_sequence INTEGER NOT NULL DEFAULT 0,
                enable_checkpoint INTEGER NOT NULL,
                last_checkpoint INTEGER NOT NULL,
                stream_health TEXT NOT NULL DEFAULT 'complete',
                last_sync_at_ms INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_issuer_revocation_states_did
                ON issuer_revocation_states(issuer_did, authorization_version);

            CREATE TABLE IF NOT EXISTS revocation_publish_configs (
                issuer_state_id TEXT NOT NULL,
                checkpoint INTEGER NOT NULL,
                transaction_index INTEGER NOT NULL,
                event_seq INTEGER NOT NULL,
                config_version INTEGER NOT NULL,
                enabled INTEGER NOT NULL,
                publish_mode INTEGER NOT NULL,
                root_publish_address TEXT NOT NULL,
                issuer_publish_address TEXT NOT NULL,
                governance_sequence INTEGER NOT NULL,
                PRIMARY KEY (issuer_state_id, checkpoint, transaction_index, event_seq)
            );

            CREATE TABLE IF NOT EXISTS credential_revocations (
                issuer_state_id TEXT NOT NULL,
                issuer_sequence INTEGER NOT NULL,
                issuer_did TEXT NOT NULL,
                issuer_key TEXT NOT NULL,
                credential_id_digest TEXT NOT NULL,
                tx_digest TEXT NOT NULL,
                event_seq INTEGER NOT NULL,
                checkpoint INTEGER NOT NULL,
                transaction_index INTEGER NOT NULL,
                sender TEXT NOT NULL,
                timestamp_ms INTEGER,
                PRIMARY KEY (issuer_state_id, issuer_sequence)
            );
            "#,
        )?;
        self.add_column_if_missing("bulletin_initializations", "checkpoint", "INTEGER")?;
        self.add_column_if_missing("indexer_state", "event_cursor_tx_digest", "TEXT")?;
        self.add_column_if_missing("indexer_state", "event_cursor_event_seq", "INTEGER")?;
        self.add_column_if_missing("indexer_state", "event_cursor_graphql", "TEXT")?;
        self.add_column_if_missing("indexer_state", "event_source", "TEXT")?;
        self.add_column_if_missing("indexer_state", "root_authority_did", "TEXT")?;
        self.add_column_if_missing("raw_events", "sender", "TEXT")?;
        self.add_column_if_missing(
            "revocation_global_configs",
            "transaction_index",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        self.add_column_if_missing(
            "revocation_global_configs",
            "event_seq",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        self.add_column_if_missing(
            "revocation_publish_configs",
            "transaction_index",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        self.add_column_if_missing(
            "revocation_publish_configs",
            "event_seq",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        self.add_column_if_missing(
            "credential_revocations",
            "issuer_key",
            "TEXT NOT NULL DEFAULT ''",
        )?;
        self.add_column_if_missing(
            "credential_revocations",
            "transaction_index",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        self.conn.execute(
            "UPDATE credential_revocations
             SET issuer_key=(SELECT issuer_key FROM issuer_revocation_states
                             WHERE issuer_state_id=credential_revocations.issuer_state_id)
             WHERE issuer_key='' AND EXISTS
               (SELECT 1 FROM issuer_revocation_states
                WHERE issuer_state_id=credential_revocations.issuer_state_id)",
            [],
        )?;
        self.conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_revocation_global_configs_position
                 ON revocation_global_configs(checkpoint, transaction_index, event_seq);
             CREATE INDEX IF NOT EXISTS idx_credential_revocations_issuer_key
                 ON credential_revocations(issuer_key, credential_id_digest);",
        )?;
        Ok(())
    }

    pub fn upsert_static_config(
        &self,
        package_id: &str,
        bulletin_object_id: Option<&str>,
    ) -> anyhow::Result<()> {
        self.conn.execute(
            "UPDATE indexer_state SET package_id = ?1, bulletin_object_id = ?2 WHERE id = 1",
            params![package_id, bulletin_object_id],
        )?;
        Ok(())
    }

    pub fn status(&self) -> anyhow::Result<IndexerStatus> {
        self.conn
            .query_row(
                "SELECT package_id, bulletin_object_id, last_processed_checkpoint,
                        event_cursor_tx_digest, event_cursor_event_seq, event_cursor_graphql,
                        event_source, latest_sequence, latest_event_digest, root_authority_did,
                        sequence_gap_detected, digest_gap_detected, last_sync_at_ms
                 FROM indexer_state WHERE id = 1",
                [],
                |row| {
                    Ok(IndexerStatus {
                        package_id: row.get(0)?,
                        bulletin_object_id: row.get(1)?,
                        last_processed_checkpoint: row.get(2)?,
                        event_cursor_tx_digest: row.get(3)?,
                        event_cursor_event_seq: row.get(4)?,
                        event_cursor_graphql: row.get(5)?,
                        event_source: row.get(6)?,
                        latest_sequence: row.get(7)?,
                        latest_event_digest: row.get(8)?,
                        root_authority_did: row.get(9)?,
                        sequence_gap_detected: row.get::<_, i64>(10)? != 0,
                        digest_gap_detected: row.get::<_, i64>(11)? != 0,
                        last_sync_at_ms: row.get(12)?,
                    })
                },
            )
            .map_err(Into::into)
    }

    #[allow(dead_code)]
    pub fn last_processed_checkpoint(&self) -> anyhow::Result<Option<u64>> {
        Ok(self
            .conn
            .query_row(
                "SELECT last_processed_checkpoint FROM indexer_state WHERE id = 1",
                [],
                |row| row.get::<_, Option<u64>>(0),
            )
            .optional()?
            .flatten())
    }

    pub fn event_cursor(&self) -> anyhow::Result<Option<EventCursor>> {
        let status = self.status()?;
        let cursor = match (
            status.event_cursor_tx_digest,
            status.event_cursor_event_seq,
            status.event_cursor_graphql,
        ) {
            (None, None, None) => None,
            (tx_digest, event_seq, graphql_cursor) => Some(EventCursor {
                tx_digest: tx_digest.unwrap_or_default(),
                event_seq: event_seq.unwrap_or_default(),
                graphql_cursor,
            }),
        };
        Ok(cursor.filter(|cursor| !cursor.is_empty()))
    }

    #[allow(dead_code)]
    pub fn insert_raw_event(&self, event: &SuiEventEnvelope) -> anyhow::Result<bool> {
        let changed = self.conn.execute(
            "INSERT OR IGNORE INTO raw_events
             (tx_digest, event_seq, checkpoint, package_id, event_type, timestamp_ms, raw_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                event.tx_digest,
                event.event_seq,
                event.checkpoint,
                event.package_id,
                event.event_type,
                event.timestamp_ms,
                serde_json::to_string(&event.raw_json)?,
            ],
        )?;
        Ok(changed > 0)
    }

    #[allow(dead_code)]
    pub fn insert_initialization(
        &self,
        envelope: &SuiEventEnvelope,
        event: &BulletinInitializedEvent,
    ) -> anyhow::Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO bulletin_initializations
             (tx_digest, event_seq, root_authority_did, meta_admins_json, admins_json,
              admin_threshold, publisher, package_address, checkpoint, timestamp_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                envelope.tx_digest,
                envelope.event_seq,
                event.root_authority_did,
                serde_json::to_string(&event.meta_admins)?,
                serde_json::to_string(&event.admins)?,
                event.admin_threshold,
                event.publisher,
                event.package_address,
                envelope.checkpoint,
                envelope.timestamp_ms,
            ],
        )?;
        self.conn.execute(
            "UPDATE indexer_state SET root_authority_did = ?1 WHERE id = 1",
            params![event.root_authority_did],
        )?;
        Ok(())
    }

    pub fn initializations(&self, limit: u64) -> anyhow::Result<Vec<BulletinInitializedEvent>> {
        let mut stmt = self.conn.prepare(
            "SELECT tx_digest, event_seq, root_authority_did, meta_admins_json, admins_json,
                    admin_threshold, publisher, package_address, checkpoint, timestamp_ms
             FROM bulletin_initializations
             ORDER BY COALESCE(timestamp_ms, 0) DESC, tx_digest DESC, event_seq DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], |row| {
            let meta_admins_json: String = row.get(3)?;
            let admins_json: String = row.get(4)?;
            Ok(BulletinInitializedEvent {
                tx_digest: Some(row.get(0)?),
                event_seq: Some(row.get(1)?),
                checkpoint: row.get(8)?,
                timestamp_ms: row.get(9)?,
                root_authority_did: row.get(2)?,
                meta_admins: serde_json::from_str(&meta_admins_json).unwrap_or_default(),
                admins: serde_json::from_str(&admins_json).unwrap_or_default(),
                admin_threshold: row.get(5)?,
                publisher: row.get(6)?,
                package_address: row.get(7)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    #[allow(dead_code)]
    pub fn apply_governance_event(
        &self,
        envelope: &SuiEventEnvelope,
        event: &GovernanceExecutionEvent,
    ) -> anyhow::Result<()> {
        if let Some(existing_digest) = self.governance_event_digest(event.sequence)? {
            if existing_digest == event.event_digest {
                return Ok(());
            }
            anyhow::bail!(
                "conflicting governance event digest for sequence {}: existing={}, incoming={}",
                event.sequence,
                existing_digest,
                event.event_digest
            );
        }

        let status = self.status()?;
        if let Some(latest_sequence) = status.latest_sequence {
            if event.sequence != latest_sequence + 1 {
                self.mark_sequence_gap()?;
            }
        } else if event.sequence != 1 {
            self.mark_sequence_gap()?;
        }
        if let Some(latest_digest) = status.latest_event_digest.as_deref() {
            if event.previous_event_digest != latest_digest {
                self.mark_digest_gap()?;
            }
        } else if !event.previous_event_digest.is_empty() {
            self.mark_digest_gap()?;
        }

        self.conn.execute(
            "INSERT OR IGNORE INTO governance_events
             (sequence, tx_digest, event_seq, event_type, event_label, root_authority_did,
              proposal_id, committee_type, target_address, subject_did, subject_type,
              subject_type_label, subject_status, subject_status_label, authorized_domains_json,
              effective_from_ms, expires_at_ms, policy_hash, metadata_hash,
              previous_event_digest, event_digest, emitted_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                     ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
            params![
                event.sequence,
                envelope.tx_digest,
                envelope.event_seq,
                event.event_type,
                event.event_label,
                event.root_authority_did,
                event.proposal_id,
                event.committee_type,
                event.target_address,
                event.subject_did,
                event.subject_type,
                event.subject_type_label,
                event.subject_status,
                event.subject_status_label,
                serde_json::to_string(&event.authorized_domains)?,
                event.effective_from_ms,
                event.expires_at_ms,
                event.policy_hash,
                event.metadata_hash,
                event.previous_event_digest,
                event.event_digest,
                event.emitted_at_ms,
            ],
        )?;

        if projects_subject_state(event.event_type)
            && event.subject_type != SubjectType::None.code()
            && !event.subject_did.is_empty()
            && self
                .subject(event.subject_type, &event.subject_did)?
                .map(|subject| event.sequence > subject.last_sequence)
                .unwrap_or(true)
        {
            self.upsert_subject_state(event)?;
        }

        if event.event_type == ACTION_ROOT_DID_ROTATE
            && status
                .latest_sequence
                .map(|latest| event.sequence > latest)
                .unwrap_or(true)
        {
            validate_root_did_rotation_event(event)?;
            self.conn.execute(
                "UPDATE indexer_state SET root_authority_did = ?1 WHERE id = 1",
                params![event.subject_did],
            )?;
        }

        if status
            .latest_sequence
            .map(|latest| event.sequence > latest)
            .unwrap_or(true)
        {
            self.conn.execute(
                "UPDATE indexer_state SET latest_sequence = ?1, latest_event_digest = ?2 WHERE id = 1",
                params![event.sequence, event.event_digest],
            )?;
        }
        Ok(())
    }

    #[allow(dead_code)]
    fn governance_event_digest(&self, sequence: u64) -> anyhow::Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT event_digest FROM governance_events WHERE sequence = ?1",
                params![sequence],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    #[allow(dead_code)]
    pub fn mark_checkpoint_synced(&self, checkpoint: u64, now_ms: u64) -> anyhow::Result<()> {
        self.conn.execute(
            "UPDATE indexer_state SET last_processed_checkpoint = ?1, last_sync_at_ms = ?2 WHERE id = 1",
            params![checkpoint, now_ms],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply_event_page(
        &mut self,
        source: &str,
        events: &[SuiEventEnvelope],
        decoded_initializations: &[(SuiEventEnvelope, BulletinInitializedEvent)],
        decoded_governance_events: &[(SuiEventEnvelope, GovernanceExecutionEvent)],
        decoded_revocations: &[(SuiEventEnvelope, CredentialRevokedEvent)],
        next_cursor: Option<&EventCursor>,
        last_processed_checkpoint: Option<u64>,
        now_ms: u64,
    ) -> anyhow::Result<()> {
        let tx = self.conn.transaction()?;
        for event in events {
            insert_raw_event_tx(&tx, event)?;
        }
        for (envelope, event) in decoded_initializations {
            insert_initialization_tx(&tx, envelope, event)?;
        }
        for (envelope, event) in decoded_governance_events {
            apply_governance_event_tx(&tx, envelope, event)?;
        }
        for (envelope, event) in decoded_revocations {
            apply_credential_revoked_tx(&tx, envelope, event, now_ms)?;
        }
        match next_cursor {
            Some(cursor) => {
                tx.execute(
                    "UPDATE indexer_state
                     SET event_cursor_tx_digest = ?1,
                         event_cursor_event_seq = ?2,
                         event_cursor_graphql = ?3,
                         event_source = ?4,
                         last_processed_checkpoint = COALESCE(?5, last_processed_checkpoint),
                         last_sync_at_ms = ?6
                     WHERE id = 1",
                    params![
                        cursor.tx_digest,
                        cursor.event_seq,
                        cursor.graphql_cursor,
                        source,
                        last_processed_checkpoint,
                        now_ms,
                    ],
                )?;
            }
            None => {
                tx.execute(
                    "UPDATE indexer_state
                     SET event_source = ?1,
                         last_processed_checkpoint = COALESCE(?2, last_processed_checkpoint),
                         last_sync_at_ms = ?3
                     WHERE id = 1",
                    params![source, last_processed_checkpoint, now_ms],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn revocation_check(
        &self,
        issuer_did: &str,
        credential_id_digest: &str,
        now_ms: u64,
    ) -> anyhow::Result<RevocationCheck> {
        revocation_check_tx(&self.conn, issuer_did, credential_id_digest, now_ms)
    }

    pub fn revocation_events(
        &self,
        issuer_did: Option<&str>,
        after: Option<(u64, u64, u64)>,
        limit: u64,
    ) -> anyhow::Result<Vec<CredentialRevocationRecord>> {
        let mut statement = self.conn.prepare(
            "SELECT issuer_state_id, issuer_sequence, issuer_did, credential_id_digest,
                    tx_digest, event_seq, checkpoint, transaction_index, sender, timestamp_ms
             FROM credential_revocations
             WHERE (?1 IS NULL OR issuer_did=?1) AND
               (?2 IS NULL OR checkpoint>?2 OR checkpoint=?2 AND
                (transaction_index>?3 OR transaction_index=?3 AND event_seq>?4))
             ORDER BY checkpoint, transaction_index, event_seq LIMIT ?5",
        )?;
        let (after_checkpoint, after_transaction_index, after_event_seq) = after
            .map(|cursor| (Some(cursor.0), Some(cursor.1), Some(cursor.2)))
            .unwrap_or((None, None, None));
        let records = statement.query_map(
            params![
                issuer_did,
                after_checkpoint,
                after_transaction_index,
                after_event_seq,
                limit
            ],
            |row| {
                Ok(CredentialRevocationRecord {
                    issuer_state_id: row.get(0)?,
                    issuer_sequence: row.get(1)?,
                    issuer_did: row.get(2)?,
                    credential_id_digest: row.get(3)?,
                    transaction_digest: row.get(4)?,
                    event_seq: row.get(5)?,
                    checkpoint: row.get(6)?,
                    transaction_index: row.get(7)?,
                    sender: row.get(8)?,
                    timestamp_ms: row.get(9)?,
                })
            },
        )?;
        records.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn revocation_health_summary(
        &self,
        now_ms: u64,
    ) -> anyhow::Result<RevocationHealthSummary> {
        let mut statement = self.conn.prepare(
            "SELECT issuer_did, MAX(CASE WHEN stream_health='gap' THEN 1 ELSE 0 END)
             FROM issuer_revocation_states GROUP BY issuer_did",
        )?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let gap_count = rows.iter().filter(|row| row.1).count() as u64;
        let issuer_count = rows.len() as u64;
        let stale = issuer_count > 0
            && self
                .status()?
                .last_sync_at_ms
                .is_none_or(|last| now_ms.saturating_sub(last) > 60_000);
        Ok(RevocationHealthSummary {
            issuer_count,
            complete_count: issuer_count.saturating_sub(gap_count),
            gap_count,
            stale,
        })
    }

    pub fn subjects(
        &self,
        subject_type: Option<u8>,
        status: Option<u8>,
        domain: Option<&str>,
    ) -> anyhow::Result<Vec<SubjectState>> {
        let mut stmt = self.conn.prepare(
            "SELECT subject_type, subject_type_label, subject_did, status, status_label,
                    authorized_domains_json, policy_hash, metadata_hash, effective_from_ms,
                    expires_at_ms, version, updated_at_ms, last_sequence, last_event_digest
             FROM subject_states
             WHERE (?1 IS NULL OR subject_type = ?1) AND (?2 IS NULL OR status = ?2)
             ORDER BY subject_type, subject_did",
        )?;
        let rows = stmt.query_map(params![subject_type, status], row_to_subject_state)?;
        let mut subjects = rows.collect::<Result<Vec<_>, _>>()?;
        if let Some(domain) = domain {
            subjects.retain(|subject| {
                subject
                    .authorized_domains
                    .iter()
                    .any(|authorized| authorized == domain)
            });
        }
        Ok(subjects)
    }

    pub fn subject(
        &self,
        subject_type: u8,
        subject_did: &str,
    ) -> anyhow::Result<Option<SubjectState>> {
        self.conn
            .query_row(
                "SELECT subject_type, subject_type_label, subject_did, status, status_label,
                        authorized_domains_json, policy_hash, metadata_hash, effective_from_ms,
                        expires_at_ms, version, updated_at_ms, last_sequence, last_event_digest
                 FROM subject_states WHERE subject_type = ?1 AND subject_did = ?2",
                params![subject_type, subject_did],
                row_to_subject_state,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn governance_events(&self, limit: u64) -> anyhow::Result<Vec<GovernanceExecutionEvent>> {
        let mut stmt = self.conn.prepare(
            "SELECT event_type, event_label, sequence, root_authority_did, proposal_id,
                    committee_type, target_address, subject_did, subject_type,
                    subject_type_label, subject_status, subject_status_label,
                    authorized_domains_json, effective_from_ms, expires_at_ms, policy_hash,
                    metadata_hash, previous_event_digest, event_digest, emitted_at_ms
             FROM governance_events ORDER BY sequence DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], |row| {
            let domains_json: String = row.get(12)?;
            Ok(GovernanceExecutionEvent {
                event_type: row.get(0)?,
                event_label: row.get(1)?,
                sequence: row.get(2)?,
                root_authority_did: row.get(3)?,
                proposal_id: row.get(4)?,
                committee_type: row.get(5)?,
                target_address: row.get(6)?,
                subject_did: row.get(7)?,
                subject_type: row.get(8)?,
                subject_type_label: row.get(9)?,
                subject_status: row.get(10)?,
                subject_status_label: row.get(11)?,
                authorized_domains: serde_json::from_str(&domains_json).unwrap_or_default(),
                effective_from_ms: row.get(13)?,
                expires_at_ms: row.get(14)?,
                policy_hash: row.get(15)?,
                metadata_hash: row.get(16)?,
                previous_event_digest: row.get(17)?,
                event_digest: row.get(18)?,
                emitted_at_ms: row.get(19)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn governance_event_at(
        &self,
        subject_type: u8,
        subject_did: &str,
        at_ms: u64,
    ) -> anyhow::Result<Option<GovernanceExecutionEvent>> {
        self.conn
            .query_row(
                "SELECT event_type, event_label, sequence, root_authority_did, proposal_id,
                        committee_type, target_address, subject_did, subject_type,
                        subject_type_label, subject_status, subject_status_label,
                        authorized_domains_json, effective_from_ms, expires_at_ms, policy_hash,
                        metadata_hash, previous_event_digest, event_digest, emitted_at_ms
                 FROM governance_events
                 WHERE subject_type = ?1 AND subject_did = ?2 AND emitted_at_ms <= ?3
                 ORDER BY sequence DESC LIMIT 1",
                params![subject_type, subject_did, at_ms],
                |row| {
                    let domains_json: String = row.get(12)?;
                    Ok(GovernanceExecutionEvent {
                        event_type: row.get(0)?,
                        event_label: row.get(1)?,
                        sequence: row.get(2)?,
                        root_authority_did: row.get(3)?,
                        proposal_id: row.get(4)?,
                        committee_type: row.get(5)?,
                        target_address: row.get(6)?,
                        subject_did: row.get(7)?,
                        subject_type: row.get(8)?,
                        subject_type_label: row.get(9)?,
                        subject_status: row.get(10)?,
                        subject_status_label: row.get(11)?,
                        authorized_domains: serde_json::from_str(&domains_json).unwrap_or_default(),
                        effective_from_ms: row.get(13)?,
                        expires_at_ms: row.get(14)?,
                        policy_hash: row.get(15)?,
                        metadata_hash: row.get(16)?,
                        previous_event_digest: row.get(17)?,
                        event_digest: row.get(18)?,
                        emitted_at_ms: row.get(19)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn raw_events(&self, limit: u64) -> anyhow::Result<Vec<RawEventRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT tx_digest, event_seq, checkpoint, package_id, event_type, timestamp_ms, raw_json
             FROM raw_events
             ORDER BY COALESCE(checkpoint, 0) DESC, tx_digest DESC, event_seq DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], |row| {
            let raw_json: String = row.get(6)?;
            Ok(RawEventRecord {
                tx_digest: row.get(0)?,
                event_seq: row.get(1)?,
                checkpoint: row.get(2)?,
                package_id: row.get(3)?,
                event_type: row.get(4)?,
                timestamp_ms: row.get(5)?,
                raw_json: serde_json::from_str(&raw_json).unwrap_or(serde_json::Value::Null),
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn summary(&self) -> anyhow::Result<TrustSummary> {
        let status = self.status()?;
        Ok(TrustSummary {
            status,
            initialization_count: self.count("bulletin_initializations", None)?,
            raw_event_count: self.count("raw_events", None)?,
            governance_event_count: self.count("governance_events", None)?,
            registrar_count: self.count("subject_states", Some("subject_type = 1"))?,
            discovery_count: self.count("subject_states", Some("subject_type = 2"))?,
            vc_issuer_count: self.count("subject_states", Some("subject_type = 3"))?,
            active_registrar_count: self
                .count("subject_states", Some("subject_type = 1 AND status = 1"))?,
            active_discovery_count: self
                .count("subject_states", Some("subject_type = 2 AND status = 1"))?,
            active_vc_issuer_count: self
                .count("subject_states", Some("subject_type = 3 AND status = 1"))?,
        })
    }

    #[allow(dead_code)]
    fn upsert_subject_state(&self, event: &GovernanceExecutionEvent) -> anyhow::Result<()> {
        self.conn.execute(
            "INSERT INTO subject_states
             (subject_type, subject_did, subject_type_label, status, status_label,
              authorized_domains_json, policy_hash, metadata_hash, effective_from_ms,
              expires_at_ms, version, updated_at_ms, last_sequence, last_event_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1, ?11, ?12, ?13)
             ON CONFLICT(subject_type, subject_did) DO UPDATE SET
                subject_type_label = excluded.subject_type_label,
                status = excluded.status,
                status_label = excluded.status_label,
                authorized_domains_json = excluded.authorized_domains_json,
                policy_hash = excluded.policy_hash,
                metadata_hash = excluded.metadata_hash,
                effective_from_ms = excluded.effective_from_ms,
                expires_at_ms = excluded.expires_at_ms,
                version = subject_states.version + 1,
                updated_at_ms = excluded.updated_at_ms,
                last_sequence = excluded.last_sequence,
                last_event_digest = excluded.last_event_digest",
            params![
                event.subject_type,
                event.subject_did,
                event.subject_type_label,
                event.subject_status,
                event.subject_status_label,
                serde_json::to_string(&event.authorized_domains)?,
                event.policy_hash,
                event.metadata_hash,
                event.effective_from_ms,
                event.expires_at_ms,
                event.emitted_at_ms,
                event.sequence,
                event.event_digest,
            ],
        )?;
        Ok(())
    }

    #[allow(dead_code)]
    fn mark_sequence_gap(&self) -> anyhow::Result<()> {
        self.conn.execute(
            "UPDATE indexer_state SET sequence_gap_detected = 1 WHERE id = 1",
            [],
        )?;
        Ok(())
    }

    #[allow(dead_code)]
    fn mark_digest_gap(&self) -> anyhow::Result<()> {
        self.conn.execute(
            "UPDATE indexer_state SET digest_gap_detected = 1 WHERE id = 1",
            [],
        )?;
        Ok(())
    }

    fn count(&self, table: &str, filter: Option<&str>) -> anyhow::Result<u64> {
        let sql = match filter {
            Some(filter) => format!("SELECT COUNT(*) FROM {table} WHERE {filter}"),
            None => format!("SELECT COUNT(*) FROM {table}"),
        };
        let count = self.conn.query_row(&sql, [], |row| row.get::<_, u64>(0))?;
        Ok(count)
    }

    fn add_column_if_missing(
        &self,
        table: &str,
        column: &str,
        definition: &str,
    ) -> anyhow::Result<()> {
        let mut stmt = self.conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let columns = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?;
        if !columns.iter().any(|existing| existing == column) {
            self.conn.execute(
                &format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"),
                [],
            )?;
        }
        Ok(())
    }
}

fn insert_raw_event_tx(
    conn: &rusqlite::Connection,
    event: &SuiEventEnvelope,
) -> anyhow::Result<bool> {
    let changed = conn.execute(
        "INSERT OR IGNORE INTO raw_events
         (tx_digest, event_seq, checkpoint, package_id, event_type, timestamp_ms, raw_json, sender)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            event.tx_digest,
            event.event_seq,
            event.checkpoint,
            event.package_id,
            event.event_type,
            event.timestamp_ms,
            serde_json::to_string(&event.raw_json)?,
            event_sender(event),
        ],
    )?;
    Ok(changed > 0)
}

fn insert_initialization_tx(
    conn: &rusqlite::Connection,
    envelope: &SuiEventEnvelope,
    event: &BulletinInitializedEvent,
) -> anyhow::Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO bulletin_initializations
         (tx_digest, event_seq, root_authority_did, meta_admins_json, admins_json,
          admin_threshold, publisher, package_address, checkpoint, timestamp_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            envelope.tx_digest,
            envelope.event_seq,
            event.root_authority_did,
            serde_json::to_string(&event.meta_admins)?,
            serde_json::to_string(&event.admins)?,
            event.admin_threshold,
            event.publisher,
            event.package_address,
            envelope.checkpoint,
            envelope.timestamp_ms,
        ],
    )?;
    conn.execute(
        "UPDATE indexer_state SET root_authority_did = ?1 WHERE id = 1",
        params![event.root_authority_did],
    )?;
    Ok(())
}

fn apply_governance_event_tx(
    conn: &rusqlite::Connection,
    envelope: &SuiEventEnvelope,
    event: &GovernanceExecutionEvent,
) -> anyhow::Result<()> {
    if let Some(existing_digest) = governance_event_digest_tx(conn, event.sequence)? {
        if existing_digest == event.event_digest {
            return Ok(());
        }
        anyhow::bail!(
            "conflicting governance event digest for sequence {}: existing={}, incoming={}",
            event.sequence,
            existing_digest,
            event.event_digest
        );
    }

    let status = status_tx(conn)?;
    if let Some(latest_sequence) = status.latest_sequence {
        if event.sequence != latest_sequence + 1 {
            mark_sequence_gap_tx(conn)?;
        }
    } else if event.sequence != 1 {
        mark_sequence_gap_tx(conn)?;
    }
    if let Some(latest_digest) = status.latest_event_digest.as_deref() {
        if event.previous_event_digest != latest_digest {
            mark_digest_gap_tx(conn)?;
        }
    } else if !event.previous_event_digest.is_empty() {
        mark_digest_gap_tx(conn)?;
    }

    conn.execute(
        "INSERT OR IGNORE INTO governance_events
         (sequence, tx_digest, event_seq, event_type, event_label, root_authority_did,
          proposal_id, committee_type, target_address, subject_did, subject_type,
          subject_type_label, subject_status, subject_status_label, authorized_domains_json,
          effective_from_ms, expires_at_ms, policy_hash, metadata_hash,
          previous_event_digest, event_digest, emitted_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                 ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
        params![
            event.sequence,
            envelope.tx_digest,
            envelope.event_seq,
            event.event_type,
            event.event_label,
            event.root_authority_did,
            event.proposal_id,
            event.committee_type,
            event.target_address,
            event.subject_did,
            event.subject_type,
            event.subject_type_label,
            event.subject_status,
            event.subject_status_label,
            serde_json::to_string(&event.authorized_domains)?,
            event.effective_from_ms,
            event.expires_at_ms,
            event.policy_hash,
            event.metadata_hash,
            event.previous_event_digest,
            event.event_digest,
            event.emitted_at_ms,
        ],
    )?;

    if projects_subject_state(event.event_type)
        && event.subject_type != SubjectType::None.code()
        && !event.subject_did.is_empty()
        && subject_tx(conn, event.subject_type, &event.subject_did)?
            .map(|subject| event.sequence > subject.last_sequence)
            .unwrap_or(true)
    {
        upsert_subject_state_tx(conn, event)?;
    }

    project_revocation_governance_tx(conn, envelope, event)?;

    if event.event_type == ACTION_ROOT_DID_ROTATE
        && status
            .latest_sequence
            .map(|latest| event.sequence > latest)
            .unwrap_or(true)
    {
        validate_root_did_rotation_event(event)?;
        conn.execute(
            "UPDATE indexer_state SET root_authority_did = ?1 WHERE id = 1",
            params![event.subject_did],
        )?;
    }

    if status
        .latest_sequence
        .map(|latest| event.sequence > latest)
        .unwrap_or(true)
    {
        conn.execute(
            "UPDATE indexer_state SET latest_sequence = ?1, latest_event_digest = ?2 WHERE id = 1",
            params![event.sequence, event.event_digest],
        )?;
    }
    Ok(())
}

fn projects_subject_state(event_type: u8) -> bool {
    !matches!(
        event_type,
        ACTION_ROOT_REVOCATION_ADDRESS_SET
            | ACTION_ROOT_REVOCATION_ADDRESS_DISABLE
            | ACTION_ROOT_ISSUER_STATE_CREATE
            | ACTION_ISSUER_ROOT_PROXY
            | ACTION_ISSUER_ROOT_OR_ISSUER
            | ACTION_ISSUER_DIRECT
            | ACTION_ISSUER_REVOCATION_DISABLE
    )
}

fn project_revocation_governance_tx(
    conn: &rusqlite::Connection,
    envelope: &SuiEventEnvelope,
    event: &GovernanceExecutionEvent,
) -> anyhow::Result<()> {
    if !matches!(
        event.event_type,
        ACTION_ROOT_REVOCATION_ADDRESS_SET
            | ACTION_ROOT_REVOCATION_ADDRESS_DISABLE
            | ACTION_ROOT_ISSUER_STATE_CREATE
            | ACTION_ISSUER_ROOT_PROXY
            | ACTION_ISSUER_ROOT_OR_ISSUER
            | ACTION_ISSUER_DIRECT
            | ACTION_ISSUER_REVOCATION_DISABLE
    ) {
        return Ok(());
    }
    let checkpoint = envelope
        .checkpoint
        .context("revocation governance event missing checkpoint")?;
    let transaction_index = event_transaction_index(envelope)?;
    if matches!(
        event.event_type,
        ACTION_ROOT_REVOCATION_ADDRESS_SET | ACTION_ROOT_REVOCATION_ADDRESS_DISABLE
    ) {
        conn.execute(
            "INSERT OR REPLACE INTO revocation_global_configs
             (governance_sequence, checkpoint, transaction_index, event_seq,
              root_publish_address, enabled, tx_digest)
             VALUES (?4, ?1, ?6, ?7, ?2, ?3, ?5)",
            params![
                checkpoint,
                if event.event_type == ACTION_ROOT_REVOCATION_ADDRESS_SET {
                    event.target_address.as_str()
                } else {
                    ZERO_ADDRESS
                },
                event.event_type == ACTION_ROOT_REVOCATION_ADDRESS_SET,
                event.sequence,
                envelope.tx_digest,
                transaction_index,
                envelope.event_seq,
            ],
        )?;
        return Ok(());
    }

    let changes = revocation_state_changes(envelope)?;
    if changes.len() != 1 {
        anyhow::bail!(
            "revocation governance transaction must change exactly one IssuerRevocationState"
        );
    }
    let (state_id, json) = &changes[0];
    let issuer_did = event.subject_did.clone();
    let issuer_key = json_bytes_hex(json, "issuer_key")?;
    let subject_type = json_u64(json, "subject_type")? as u8;
    let authorization_version = json_u64(json, "authorization_version")?;
    let bulletin_id = json_string(json, "bulletin_id")?;
    let publish_mode = json_u64(json, "publish_mode")? as u8;
    let issuer_publish_address = json_string(json, "issuer_publish_address")?;
    let last_sequence = json_u64(json, "last_sequence")?;
    let enabled = json_bool(json, "enabled")?;
    let config_version = json_u64(json, "config_version")?;
    let root_publish_address =
        root_publish_address_at(conn, checkpoint, transaction_index, envelope.event_seq)?
            .unwrap_or_default();

    let expected_issuer_key = hex::encode(Sha256::digest(issuer_did.as_bytes()));
    if issuer_key != expected_issuer_key || subject_type != event.subject_type {
        anyhow::bail!("IssuerRevocationState does not match governance issuer binding");
    }
    let existing = conn
        .query_row(
            "SELECT issuer_did, issuer_key, subject_type, authorization_version, bulletin_id,
                    config_version FROM issuer_revocation_states WHERE issuer_state_id=?1",
            params![state_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, u8>(2)?,
                    row.get::<_, u64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, u64>(5)?,
                ))
            },
        )
        .optional()?;
    if let Some(existing) = &existing {
        if existing.0 != issuer_did
            || existing.1 != issuer_key
            || existing.2 != subject_type
            || existing.3 != authorization_version
            || existing.4 != bulletin_id
            || config_version != existing.5 + 1
        {
            anyhow::bail!(
                "IssuerRevocationState update violates immutable binding or version order"
            );
        }
    } else {
        let latest_authorization_version = conn.query_row(
            "SELECT MAX(authorization_version) FROM issuer_revocation_states
                 WHERE issuer_did=?1 AND subject_type=?2",
            params![issuer_did, subject_type],
            |row| row.get::<_, Option<u64>>(0),
        )?;
        let expected_authorization_version = latest_authorization_version
            .map(|version| version + 1)
            .unwrap_or(1);
        if config_version != 1 || authorization_version != expected_authorization_version {
            anyhow::bail!(
                "new IssuerRevocationState has an invalid initial configuration or authorization generation"
            );
        }
    }
    conn.execute(
        "INSERT INTO issuer_revocation_states
         (issuer_state_id, issuer_did, issuer_key, subject_type, authorization_version,
          bulletin_id, enabled, publish_mode, issuer_publish_address, config_version,
          last_sequence, enable_checkpoint, last_checkpoint, stream_health)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12, 'complete')
         ON CONFLICT(issuer_state_id) DO UPDATE SET
          enabled=excluded.enabled, publish_mode=excluded.publish_mode,
          issuer_publish_address=excluded.issuer_publish_address,
          config_version=excluded.config_version, last_checkpoint=excluded.last_checkpoint",
        params![
            state_id,
            issuer_did,
            issuer_key,
            subject_type,
            authorization_version,
            bulletin_id,
            enabled,
            publish_mode,
            issuer_publish_address,
            config_version,
            last_sequence,
            checkpoint,
        ],
    )?;
    conn.execute(
        "INSERT OR REPLACE INTO revocation_publish_configs
         (issuer_state_id, checkpoint, transaction_index, event_seq, config_version,
          enabled, publish_mode, root_publish_address, issuer_publish_address, governance_sequence)
         VALUES (?1, ?2, ?9, ?10, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            state_id,
            checkpoint,
            config_version,
            enabled,
            publish_mode,
            root_publish_address,
            issuer_publish_address,
            event.sequence,
            transaction_index,
            envelope.event_seq,
        ],
    )?;
    Ok(())
}

fn apply_credential_revoked_tx(
    conn: &rusqlite::Connection,
    envelope: &SuiEventEnvelope,
    event: &CredentialRevokedEvent,
    now_ms: u64,
) -> anyhow::Result<()> {
    if event.issuer_sequence == 0 {
        anyhow::bail!("credential revocation sequence must be positive");
    }
    let checkpoint = envelope
        .checkpoint
        .context("credential revocation event missing checkpoint")?;
    let transaction_index = event_transaction_index(envelope)?;
    let sender = event_sender(envelope).context("credential revocation event missing sender")?;
    let (issuer_did, issuer_key) = conn
        .query_row(
            "SELECT issuer_did, issuer_key FROM issuer_revocation_states WHERE issuer_state_id = ?1",
            params![event.issuer_state_id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?
        .context("credential revocation references unknown issuer state")?;
    let config = conn
        .query_row(
            "SELECT enabled, publish_mode, root_publish_address, issuer_publish_address
             FROM revocation_publish_configs
             WHERE issuer_state_id = ?1 AND
               (checkpoint < ?2 OR checkpoint = ?2 AND
                (transaction_index < ?3 OR transaction_index = ?3 AND event_seq <= ?4))
             ORDER BY checkpoint DESC, transaction_index DESC, event_seq DESC LIMIT 1",
            params![
                event.issuer_state_id,
                checkpoint,
                transaction_index,
                envelope.event_seq
            ],
            |row| {
                Ok((
                    row.get::<_, bool>(0)?,
                    row.get::<_, u8>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            },
        )
        .optional()?
        .context("credential revocation has no effective publish configuration")?;
    if !config.0 {
        anyhow::bail!("credential revocation state was disabled at event checkpoint");
    }
    let sender = normalize_address(&sender);
    let root_publish_address =
        root_publish_address_at(conn, checkpoint, transaction_index, envelope.event_seq)?
            .unwrap_or_default();
    let root_allowed = matches!(config.1, 1 | 2)
        && sender == normalize_address(&root_publish_address)
        && root_config_enabled_at(conn, checkpoint, transaction_index, envelope.event_seq)?;
    let issuer_allowed = matches!(config.1, 2 | 3) && sender == normalize_address(&config.3);
    if !root_allowed && !issuer_allowed {
        anyhow::bail!("credential revocation sender is not authorized by historical configuration");
    }

    let existing = conn
        .query_row(
            "SELECT credential_id_digest, tx_digest, event_seq FROM credential_revocations
             WHERE issuer_state_id = ?1 AND issuer_sequence = ?2",
            params![event.issuer_state_id, event.issuer_sequence],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, u64>(2)?,
                ))
            },
        )
        .optional()?;
    if let Some(existing) = existing {
        if existing
            == (
                event.credential_id_digest.clone(),
                envelope.tx_digest.clone(),
                envelope.event_seq,
            )
        {
            return Ok(());
        }
        anyhow::bail!("conflicting credential revocation sequence");
    }
    conn.execute(
        "INSERT INTO credential_revocations
         (issuer_state_id, issuer_sequence, issuer_did, issuer_key, credential_id_digest,
          tx_digest, event_seq, checkpoint, transaction_index, sender, timestamp_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            event.issuer_state_id,
            event.issuer_sequence,
            issuer_did,
            issuer_key,
            event.credential_id_digest,
            envelope.tx_digest,
            envelope.event_seq,
            checkpoint,
            transaction_index,
            sender,
            envelope.timestamp_ms,
        ],
    )?;
    let (count, maximum) = conn.query_row(
        "SELECT COUNT(*), COALESCE(MAX(issuer_sequence), 0) FROM credential_revocations
         WHERE issuer_state_id=?1",
        params![event.issuer_state_id],
        |row| Ok((row.get::<_, u64>(0)?, row.get::<_, u64>(1)?)),
    )?;
    let health = if count == maximum { "complete" } else { "gap" };
    conn.execute(
        "UPDATE issuer_revocation_states
         SET last_sequence=?2, last_checkpoint=?3, stream_health=?4, last_sync_at_ms=?5
         WHERE issuer_state_id=?1",
        params![event.issuer_state_id, maximum, checkpoint, health, now_ms],
    )?;
    Ok(())
}

fn revocation_check_tx(
    conn: &rusqlite::Connection,
    issuer_did: &str,
    credential_id_digest: &str,
    now_ms: u64,
) -> anyhow::Result<RevocationCheck> {
    let mut statement = conn.prepare(
        "SELECT issuer_state_id, stream_health, last_sync_at_ms
         FROM issuer_revocation_states WHERE issuer_did=?1",
    )?;
    let states = statement
        .query_map(params![issuer_did], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<u64>>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if states.is_empty() {
        return Ok(RevocationCheck {
            enabled: false,
            revoked: false,
            status: "not_enabled".to_string(),
            issuer_did: issuer_did.to_string(),
            credential_id_digest: credential_id_digest.to_string(),
            issuer_state_id: None,
            issuer_sequence: None,
            checkpoint: None,
            transaction_digest: None,
            stream_health: "not_enabled".to_string(),
        });
    }
    let global_last_sync = status_tx(conn)?.last_sync_at_ms;
    let issuer_key = hex::encode(Sha256::digest(issuer_did.as_bytes()));
    let health = if states.iter().any(|state| state.1 == "gap") {
        "gap"
    } else if global_last_sync.is_none() {
        "incomplete"
    } else if now_ms.saturating_sub(global_last_sync.unwrap_or_default()) > 60_000 {
        "stale"
    } else {
        "complete"
    };
    let revoked = conn
        .query_row(
            "SELECT issuer_state_id, issuer_sequence, checkpoint, tx_digest
             FROM credential_revocations
             WHERE issuer_key=?1 AND credential_id_digest=?2
             ORDER BY checkpoint DESC LIMIT 1",
            params![issuer_key, credential_id_digest],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, u64>(1)?,
                    row.get::<_, u64>(2)?,
                    row.get::<_, String>(3)?,
                ))
            },
        )
        .optional()?;
    if revoked.is_none() && health != "complete" {
        return Ok(RevocationCheck {
            enabled: true,
            revoked: false,
            status: "unknown".to_string(),
            issuer_did: issuer_did.to_string(),
            credential_id_digest: credential_id_digest.to_string(),
            issuer_state_id: None,
            issuer_sequence: None,
            checkpoint: None,
            transaction_digest: None,
            stream_health: health.to_string(),
        });
    }
    Ok(RevocationCheck {
        enabled: true,
        revoked: revoked.is_some(),
        status: if revoked.is_some() {
            "revoked"
        } else {
            "not_observed"
        }
        .to_string(),
        issuer_did: issuer_did.to_string(),
        credential_id_digest: credential_id_digest.to_string(),
        issuer_state_id: revoked.as_ref().map(|value| value.0.clone()),
        issuer_sequence: revoked.as_ref().map(|value| value.1),
        checkpoint: revoked.as_ref().map(|value| value.2),
        transaction_digest: revoked.map(|value| value.3),
        stream_health: health.to_string(),
    })
}

fn root_publish_address_at(
    conn: &rusqlite::Connection,
    checkpoint: u64,
    transaction_index: u64,
    event_seq: u64,
) -> anyhow::Result<Option<String>> {
    conn.query_row(
        "SELECT root_publish_address FROM revocation_global_configs
         WHERE enabled=1 AND (checkpoint < ?1 OR checkpoint = ?1 AND
           (transaction_index < ?2 OR transaction_index = ?2 AND event_seq <= ?3))
         ORDER BY checkpoint DESC, transaction_index DESC, event_seq DESC LIMIT 1",
        params![checkpoint, transaction_index, event_seq],
        |row| row.get(0),
    )
    .optional()
    .map_err(Into::into)
}

fn root_config_enabled_at(
    conn: &rusqlite::Connection,
    checkpoint: u64,
    transaction_index: u64,
    event_seq: u64,
) -> anyhow::Result<bool> {
    Ok(conn
        .query_row(
            "SELECT enabled FROM revocation_global_configs
             WHERE checkpoint < ?1 OR checkpoint = ?1 AND
               (transaction_index < ?2 OR transaction_index = ?2 AND event_seq <= ?3)
             ORDER BY checkpoint DESC, transaction_index DESC, event_seq DESC LIMIT 1",
            params![checkpoint, transaction_index, event_seq],
            |row| row.get::<_, bool>(0),
        )
        .optional()?
        .unwrap_or(false))
}

fn event_sender(envelope: &SuiEventEnvelope) -> Option<String> {
    envelope
        .raw_json
        .pointer("/transactionContext/sender")
        .or_else(|| envelope.raw_json.get("transactionSender"))
        .or_else(|| envelope.raw_json.get("sender"))
        .and_then(serde_json::Value::as_str)
        .map(ToString::to_string)
}

fn event_transaction_index(envelope: &SuiEventEnvelope) -> anyhow::Result<u64> {
    envelope
        .raw_json
        .pointer("/transactionContext/transactionIndex")
        .or_else(|| envelope.raw_json.get("transactionIndex"))
        .and_then(serde_json::Value::as_u64)
        .context("revocation event missing transaction index")
}

fn revocation_state_changes(
    envelope: &SuiEventEnvelope,
) -> anyhow::Result<Vec<(String, serde_json::Value)>> {
    let changes = envelope
        .raw_json
        .pointer("/transactionContext/objectChanges")
        .or_else(|| envelope.raw_json.get("objectChanges"))
        .and_then(serde_json::Value::as_array)
        .context("revocation governance event missing object changes")?;
    changes
        .iter()
        .filter(|change| {
            change
                .get("objectType")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|value| value.ends_with("::bulletin::IssuerRevocationState"))
        })
        .map(|change| {
            Ok((
                change
                    .get("objectId")
                    .and_then(serde_json::Value::as_str)
                    .context("IssuerRevocationState change missing object ID")?
                    .to_string(),
                change
                    .get("json")
                    .cloned()
                    .context("IssuerRevocationState change missing JSON")?,
            ))
        })
        .collect::<anyhow::Result<Vec<_>>>()
}

fn json_value<'a>(value: &'a serde_json::Value, name: &str) -> Option<&'a serde_json::Value> {
    if let Some(found) = value.get(name) {
        return Some(found);
    }
    value
        .as_object()?
        .values()
        .find_map(|child| json_value(child, name))
}

fn json_string(value: &serde_json::Value, name: &str) -> anyhow::Result<String> {
    let value = json_value(value, name).with_context(|| format!("missing object field {name}"))?;
    if let Some(text) = value.as_str() {
        return Ok(text.to_string());
    }
    if let Some(bytes) = value.as_array() {
        let decoded = bytes
            .iter()
            .map(|item| item.as_u64().and_then(|v| u8::try_from(v).ok()))
            .collect::<Option<Vec<_>>>()
            .context("invalid byte vector object field")?;
        return Ok(hex::encode(decoded));
    }
    anyhow::bail!("invalid string object field {name}")
}

fn json_bytes_hex(value: &serde_json::Value, name: &str) -> anyhow::Result<String> {
    let value = json_value(value, name).with_context(|| format!("missing object field {name}"))?;
    if let Some(text) = value.as_str() {
        let normalized = text.strip_prefix("0x").unwrap_or(text);
        if normalized.len() == 64 && normalized.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Ok(normalized.to_ascii_lowercase());
        }
        return BASE64_STANDARD
            .decode(text)
            .map(hex::encode)
            .with_context(|| format!("invalid byte vector object field {name}"));
    }
    let bytes = value
        .as_array()
        .and_then(|items| {
            items
                .iter()
                .map(|item| item.as_u64().and_then(|number| u8::try_from(number).ok()))
                .collect::<Option<Vec<_>>>()
        })
        .with_context(|| format!("invalid byte vector object field {name}"))?;
    Ok(hex::encode(bytes))
}

fn json_u64(value: &serde_json::Value, name: &str) -> anyhow::Result<u64> {
    let value = json_value(value, name).with_context(|| format!("missing object field {name}"))?;
    value
        .as_u64()
        .or_else(|| {
            value.as_f64().and_then(|number| {
                (number.is_finite()
                    && number >= 0.0
                    && number.fract() == 0.0
                    && number <= u64::MAX as f64)
                    .then_some(number as u64)
            })
        })
        .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
        .with_context(|| format!("invalid u64 object field {name}"))
}

fn json_bool(value: &serde_json::Value, name: &str) -> anyhow::Result<bool> {
    json_value(value, name)
        .and_then(serde_json::Value::as_bool)
        .with_context(|| format!("invalid bool object field {name}"))
}

fn status_tx(conn: &rusqlite::Connection) -> anyhow::Result<IndexerStatus> {
    conn.query_row(
        "SELECT package_id, bulletin_object_id, last_processed_checkpoint,
                event_cursor_tx_digest, event_cursor_event_seq, event_cursor_graphql,
                event_source, latest_sequence, latest_event_digest, root_authority_did,
                sequence_gap_detected, digest_gap_detected, last_sync_at_ms
         FROM indexer_state WHERE id = 1",
        [],
        |row| {
            Ok(IndexerStatus {
                package_id: row.get(0)?,
                bulletin_object_id: row.get(1)?,
                last_processed_checkpoint: row.get(2)?,
                event_cursor_tx_digest: row.get(3)?,
                event_cursor_event_seq: row.get(4)?,
                event_cursor_graphql: row.get(5)?,
                event_source: row.get(6)?,
                latest_sequence: row.get(7)?,
                latest_event_digest: row.get(8)?,
                root_authority_did: row.get(9)?,
                sequence_gap_detected: row.get::<_, i64>(10)? != 0,
                digest_gap_detected: row.get::<_, i64>(11)? != 0,
                last_sync_at_ms: row.get(12)?,
            })
        },
    )
    .map_err(Into::into)
}

fn governance_event_digest_tx(
    conn: &rusqlite::Connection,
    sequence: u64,
) -> anyhow::Result<Option<String>> {
    conn.query_row(
        "SELECT event_digest FROM governance_events WHERE sequence = ?1",
        params![sequence],
        |row| row.get(0),
    )
    .optional()
    .map_err(Into::into)
}

fn subject_tx(
    conn: &rusqlite::Connection,
    subject_type: u8,
    subject_did: &str,
) -> anyhow::Result<Option<SubjectState>> {
    conn.query_row(
        "SELECT subject_type, subject_type_label, subject_did, status, status_label,
                authorized_domains_json, policy_hash, metadata_hash, effective_from_ms,
                expires_at_ms, version, updated_at_ms, last_sequence, last_event_digest
         FROM subject_states WHERE subject_type = ?1 AND subject_did = ?2",
        params![subject_type, subject_did],
        row_to_subject_state,
    )
    .optional()
    .map_err(Into::into)
}

fn upsert_subject_state_tx(
    conn: &rusqlite::Connection,
    event: &GovernanceExecutionEvent,
) -> anyhow::Result<()> {
    conn.execute(
        "INSERT INTO subject_states
         (subject_type, subject_did, subject_type_label, status, status_label,
          authorized_domains_json, policy_hash, metadata_hash, effective_from_ms,
          expires_at_ms, version, updated_at_ms, last_sequence, last_event_digest)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1, ?11, ?12, ?13)
         ON CONFLICT(subject_type, subject_did) DO UPDATE SET
            subject_type_label = excluded.subject_type_label,
            status = excluded.status,
            status_label = excluded.status_label,
            authorized_domains_json = excluded.authorized_domains_json,
            policy_hash = excluded.policy_hash,
            metadata_hash = excluded.metadata_hash,
            effective_from_ms = excluded.effective_from_ms,
            expires_at_ms = excluded.expires_at_ms,
            version = subject_states.version + 1,
            updated_at_ms = excluded.updated_at_ms,
            last_sequence = excluded.last_sequence,
            last_event_digest = excluded.last_event_digest",
        params![
            event.subject_type,
            event.subject_did,
            event.subject_type_label,
            event.subject_status,
            event.subject_status_label,
            serde_json::to_string(&event.authorized_domains)?,
            event.policy_hash,
            event.metadata_hash,
            event.effective_from_ms,
            event.expires_at_ms,
            event.emitted_at_ms,
            event.sequence,
            event.event_digest,
        ],
    )?;
    Ok(())
}

fn mark_sequence_gap_tx(conn: &rusqlite::Connection) -> anyhow::Result<()> {
    conn.execute(
        "UPDATE indexer_state SET sequence_gap_detected = 1 WHERE id = 1",
        [],
    )?;
    Ok(())
}

fn mark_digest_gap_tx(conn: &rusqlite::Connection) -> anyhow::Result<()> {
    conn.execute(
        "UPDATE indexer_state SET digest_gap_detected = 1 WHERE id = 1",
        [],
    )?;
    Ok(())
}

fn row_to_subject_state(row: &rusqlite::Row<'_>) -> rusqlite::Result<SubjectState> {
    let domains_json: String = row.get(5)?;
    Ok(SubjectState {
        subject_type: row.get(0)?,
        subject_type_label: row.get(1)?,
        subject_did: row.get(2)?,
        status: row.get(3)?,
        status_label: row.get(4)?,
        authorized_domains: serde_json::from_str(&domains_json).unwrap_or_default(),
        policy_hash: row.get(6)?,
        metadata_hash: row.get(7)?,
        effective_from_ms: row.get(8)?,
        expires_at_ms: row.get(9)?,
        version: row.get(10)?,
        updated_at_ms: row.get(11)?,
        last_sequence: row.get(12)?,
        last_event_digest: row.get(13)?,
    })
}

pub fn status_code_from_label(label: &str) -> Option<u8> {
    match label {
        "none" => Some(SubjectStatus::None.code()),
        "active" => Some(SubjectStatus::Active.code()),
        "suspended" => Some(SubjectStatus::Suspended.code()),
        "revoked" => Some(SubjectStatus::Revoked.code()),
        _ => None,
    }
}

fn validate_root_did_rotation_event(event: &GovernanceExecutionEvent) -> anyhow::Result<()> {
    if event.subject_did.is_empty() {
        anyhow::bail!("root DID rotation event has an empty subject_did");
    }
    if event.root_authority_did == event.subject_did {
        anyhow::bail!("root DID rotation event does not change the root DID");
    }
    if event.subject_type != SubjectType::None.code() {
        anyhow::bail!("root DID rotation event has invalid subject_type");
    }
    if event.subject_status != SubjectStatus::None.code() {
        anyhow::bail!("root DID rotation event has invalid subject_status");
    }
    if !event.authorized_domains.is_empty() {
        anyhow::bail!("root DID rotation event must not carry authorized_domains");
    }
    if event.effective_from_ms != 0 || event.expires_at_ms != 0 {
        anyhow::bail!("root DID rotation event must not carry subject timing");
    }
    if normalize_address(&event.target_address) != ZERO_ADDRESS {
        anyhow::bail!("root DID rotation event must use zero target_address");
    }
    Ok(())
}

fn normalize_address(value: &str) -> String {
    let raw = value
        .strip_prefix("0x")
        .unwrap_or(value)
        .to_ascii_lowercase();
    format!("0x{raw:0>64}")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::domain::{action_label, is_subject_authorized};

    fn test_store() -> Store {
        let store = Store::open_in_memory().unwrap();
        store.migrate().unwrap();
        store
            .upsert_static_config("0xpackage", Some("0xbulletin"))
            .unwrap();
        store
    }

    #[test]
    fn object_u64_accepts_integral_grpc_json_numbers_only() {
        assert_eq!(json_u64(&json!({"value": 1.0}), "value").unwrap(), 1);
        assert_eq!(json_u64(&json!({"value": "2"}), "value").unwrap(), 2);
        assert!(json_u64(&json!({"value": 1.5}), "value").is_err());
        assert!(json_u64(&json!({"value": -1.0}), "value").is_err());
    }

    fn envelope(tx: &str, seq: u64, checkpoint: u64) -> SuiEventEnvelope {
        SuiEventEnvelope {
            tx_digest: tx.to_string(),
            event_seq: seq,
            package_id: "0xpackage".to_string(),
            event_type: "0xpackage::bulletin::GovernanceExecutionEvent".to_string(),
            checkpoint: Some(checkpoint),
            timestamp_ms: Some(1000),
            cursor_tx_digest: tx.to_string(),
            cursor_event_seq: seq,
            parsed_json: json!({}),
            raw_json: json!({"tx": tx}),
        }
    }

    fn governance(
        sequence: u64,
        subject_status: u8,
        previous_digest: &str,
        digest: &str,
    ) -> GovernanceExecutionEvent {
        governance_for(
            sequence,
            31,
            2,
            "did:oan:DISC:one",
            subject_status,
            vec!["example.org".to_string()],
            previous_digest,
            digest,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn governance_for(
        sequence: u64,
        event_type: u8,
        subject_type: u8,
        subject_did: &str,
        subject_status: u8,
        authorized_domains: Vec<String>,
        previous_digest: &str,
        digest: &str,
    ) -> GovernanceExecutionEvent {
        GovernanceExecutionEvent {
            event_type,
            event_label: action_label(event_type),
            sequence,
            root_authority_did: "did:oan:root".to_string(),
            proposal_id: sequence,
            committee_type: 2,
            target_address: "0xabc".to_string(),
            subject_did: subject_did.to_string(),
            subject_type,
            subject_type_label: SubjectType::from_code(subject_type).label(),
            subject_status,
            subject_status_label: SubjectStatus::from_code(subject_status).label(),
            authorized_domains,
            effective_from_ms: 1,
            expires_at_ms: 0,
            policy_hash: "policy".to_string(),
            metadata_hash: "metadata".to_string(),
            previous_event_digest: previous_digest.to_string(),
            event_digest: digest.to_string(),
            emitted_at_ms: 100,
        }
    }

    #[test]
    fn root_did_rotation_updates_current_root_and_is_idempotent() {
        let store = test_store();
        let mut rotation = governance_for(1, 51, 0, "did:oan:RootNew", 0, vec![], "", "d1");
        rotation.root_authority_did = "did:oan:RootOld".to_string();
        rotation.target_address = "0x0".to_string();
        rotation.effective_from_ms = 0;
        let env = envelope("tx-rotate", 0, 1);
        store.apply_governance_event(&env, &rotation).unwrap();
        assert_eq!(
            store.status().unwrap().root_authority_did.as_deref(),
            Some("did:oan:RootNew")
        );
        store.apply_governance_event(&env, &rotation).unwrap();
        assert_eq!(store.governance_events(10).unwrap().len(), 1);
    }

    #[test]
    fn root_did_rotation_rejects_invalid_event_shape() {
        let store = test_store();
        let mut rotation = governance_for(1, 51, 0, "did:oan:RootNew", 0, vec![], "", "d1");
        rotation.root_authority_did = "did:oan:RootOld".to_string();
        rotation.target_address = "0xabc".to_string();
        rotation.effective_from_ms = 0;
        let err = store
            .apply_governance_event(&envelope("tx-rotate", 0, 1), &rotation)
            .unwrap_err();
        assert!(err.to_string().contains("zero target_address"));
    }

    #[test]
    fn stores_initialization_and_raw_event() {
        let store = test_store();
        let env = envelope("tx-init", 0, 9);
        store.insert_raw_event(&env).unwrap();
        store
            .insert_initialization(
                &env,
                &BulletinInitializedEvent {
                    tx_digest: None,
                    event_seq: None,
                    checkpoint: None,
                    timestamp_ms: None,
                    root_authority_did: "did:oan:root".to_string(),
                    meta_admins: vec!["0x1".to_string()],
                    admins: vec!["0x1".to_string()],
                    admin_threshold: 1,
                    publisher: "0x1".to_string(),
                    package_address: "0xpackage".to_string(),
                },
            )
            .unwrap();

        let initializations = store.initializations(10).unwrap();
        assert_eq!(initializations.len(), 1);
        assert_eq!(initializations[0].checkpoint, Some(9));
        assert_eq!(initializations[0].root_authority_did, "did:oan:root");

        let raw = store.raw_events(10).unwrap();
        assert_eq!(raw.len(), 1);
        assert_eq!(raw[0].tx_digest, "tx-init");
    }

    #[test]
    fn applies_subject_state_and_domain_filter() {
        let store = test_store();
        let env = envelope("tx-1", 0, 1);
        let event = governance(1, SubjectStatus::Active.code(), "", "d1");
        store.apply_governance_event(&env, &event).unwrap();

        let subject = store.subject(2, "did:oan:DISC:one").unwrap().unwrap();
        assert_eq!(subject.status_label, "active");
        assert_eq!(subject.version, 1);
        assert!(is_subject_authorized(Some(&subject), 100).authorized);

        let by_domain = store
            .subjects(Some(2), Some(1), Some("example.org"))
            .unwrap();
        assert_eq!(by_domain.len(), 1);
        let missing_domain = store
            .subjects(Some(2), Some(1), Some("other.example"))
            .unwrap();
        assert!(missing_domain.is_empty());
    }

    #[test]
    fn updates_subject_state_version_on_lifecycle_change() {
        let store = test_store();
        store
            .apply_governance_event(&envelope("tx-1", 0, 1), &governance(1, 1, "", "d1"))
            .unwrap();
        store
            .apply_governance_event(&envelope("tx-2", 0, 2), &governance(2, 2, "d1", "d2"))
            .unwrap();

        let subject = store.subject(2, "did:oan:DISC:one").unwrap().unwrap();
        assert_eq!(subject.status_label, "suspended");
        assert_eq!(subject.version, 2);
        assert!(!is_subject_authorized(Some(&subject), 100).authorized);
    }

    #[test]
    fn marks_sequence_and_digest_gaps() {
        let store = test_store();
        store
            .apply_governance_event(&envelope("tx-1", 0, 1), &governance(2, 1, "wrong", "d2"))
            .unwrap();
        let status = store.status().unwrap();
        assert!(status.sequence_gap_detected);
        assert!(status.digest_gap_detected);
    }

    #[test]
    fn summary_counts_roles_and_events() {
        let store = test_store();
        store.insert_raw_event(&envelope("tx-1", 0, 1)).unwrap();
        store
            .apply_governance_event(&envelope("tx-1", 0, 1), &governance(1, 1, "", "d1"))
            .unwrap();
        let summary = store.summary().unwrap();
        assert_eq!(summary.raw_event_count, 1);
        assert_eq!(summary.governance_event_count, 1);
        assert_eq!(summary.discovery_count, 1);
        assert_eq!(summary.active_discovery_count, 1);
    }

    #[test]
    fn duplicate_governance_event_is_idempotent() {
        let store = test_store();
        let event = governance(1, SubjectStatus::Active.code(), "", "d1");
        store
            .apply_governance_event(&envelope("tx-1", 0, 1), &event)
            .unwrap();
        store
            .apply_governance_event(&envelope("tx-1", 0, 1), &event)
            .unwrap();

        let summary = store.summary().unwrap();
        assert_eq!(summary.governance_event_count, 1);
        assert_eq!(summary.status.latest_sequence, Some(1));
        assert!(!summary.status.sequence_gap_detected);
        assert!(!summary.status.digest_gap_detected);

        let subject = store.subject(2, "did:oan:DISC:one").unwrap().unwrap();
        assert_eq!(subject.version, 1);
    }

    #[test]
    fn same_sequence_with_different_digest_is_rejected() {
        let store = test_store();
        store
            .apply_governance_event(&envelope("tx-1", 0, 1), &governance(1, 1, "", "d1"))
            .unwrap();
        let err = store
            .apply_governance_event(&envelope("tx-2", 0, 1), &governance(1, 1, "", "d2"))
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("conflicting governance event digest")
        );
    }

    #[test]
    fn projects_all_current_governance_event_types_without_spurious_subjects() {
        let store = test_store();
        let mut previous = String::new();
        let cases = [
            (1, SubjectType::None.code(), "", SubjectStatus::None.code()),
            (2, SubjectType::None.code(), "", SubjectStatus::None.code()),
            (3, SubjectType::None.code(), "", SubjectStatus::None.code()),
            (4, SubjectType::None.code(), "", SubjectStatus::None.code()),
            (11, SubjectType::None.code(), "", SubjectStatus::None.code()),
            (12, SubjectType::None.code(), "", SubjectStatus::None.code()),
            (13, SubjectType::None.code(), "", SubjectStatus::None.code()),
            (14, SubjectType::None.code(), "", SubjectStatus::None.code()),
            (15, SubjectType::None.code(), "", SubjectStatus::None.code()),
            (
                21,
                SubjectType::Registrar.code(),
                "did:oan:INRG:all-events",
                SubjectStatus::Active.code(),
            ),
            (
                25,
                SubjectType::Registrar.code(),
                "did:oan:INRG:all-events",
                SubjectStatus::Active.code(),
            ),
            (
                22,
                SubjectType::Registrar.code(),
                "did:oan:INRG:all-events",
                SubjectStatus::Suspended.code(),
            ),
            (
                23,
                SubjectType::Registrar.code(),
                "did:oan:INRG:all-events",
                SubjectStatus::Active.code(),
            ),
            (
                24,
                SubjectType::Registrar.code(),
                "did:oan:INRG:all-events",
                SubjectStatus::Revoked.code(),
            ),
            (
                31,
                SubjectType::Discovery.code(),
                "did:oan:DISC:all-events",
                SubjectStatus::Active.code(),
            ),
            (
                32,
                SubjectType::Discovery.code(),
                "did:oan:DISC:all-events",
                SubjectStatus::Active.code(),
            ),
            (
                33,
                SubjectType::Discovery.code(),
                "did:oan:DISC:all-events",
                SubjectStatus::Suspended.code(),
            ),
            (
                34,
                SubjectType::Discovery.code(),
                "did:oan:DISC:all-events",
                SubjectStatus::Active.code(),
            ),
            (
                35,
                SubjectType::Discovery.code(),
                "did:oan:DISC:all-events",
                SubjectStatus::Revoked.code(),
            ),
            (
                41,
                SubjectType::VcIssuer.code(),
                "did:oan:VCIS:all-events",
                SubjectStatus::Active.code(),
            ),
            (
                42,
                SubjectType::VcIssuer.code(),
                "did:oan:VCIS:all-events",
                SubjectStatus::Suspended.code(),
            ),
            (
                43,
                SubjectType::VcIssuer.code(),
                "did:oan:VCIS:all-events",
                SubjectStatus::Active.code(),
            ),
            (
                44,
                SubjectType::VcIssuer.code(),
                "did:oan:VCIS:all-events",
                SubjectStatus::Revoked.code(),
            ),
        ];

        for (offset, (event_type, subject_type, subject_did, subject_status)) in
            cases.iter().copied().enumerate()
        {
            let sequence = offset as u64 + 1;
            let digest = format!("digest-{sequence}");
            let domains = if event_type == 25 || event_type == 32 {
                vec!["domain-a".to_string(), "domain-b".to_string()]
            } else {
                Vec::new()
            };
            store
                .apply_governance_event(
                    &envelope(&format!("tx-{sequence}"), 0, sequence),
                    &governance_for(
                        sequence,
                        event_type,
                        subject_type,
                        subject_did,
                        subject_status,
                        domains,
                        &previous,
                        &digest,
                    ),
                )
                .unwrap();
            previous = digest;
        }

        let summary = store.summary().unwrap();
        assert_eq!(summary.governance_event_count, cases.len() as u64);
        assert_eq!(summary.registrar_count, 1);
        assert_eq!(summary.discovery_count, 1);
        assert_eq!(summary.vc_issuer_count, 1);
        assert_eq!(summary.active_registrar_count, 0);
        assert_eq!(summary.active_discovery_count, 0);
        assert_eq!(summary.active_vc_issuer_count, 0);
        assert!(!summary.status.sequence_gap_detected);
        assert!(!summary.status.digest_gap_detected);

        let events = store.governance_events(30).unwrap();
        assert_eq!(events.first().unwrap().event_label, "vc_issuer_revoke");
        assert_eq!(events.last().unwrap().event_label, "meta_add");
        assert!(store.subjects(None, None, None).unwrap().len() == 3);
    }

    #[test]
    fn unknown_event_and_subject_codes_are_retained_for_audit() {
        let store = test_store();
        store
            .apply_governance_event(
                &envelope("tx-unknown", 0, 1),
                &governance_for(
                    1,
                    99,
                    9,
                    "did:oan:UNKN:subject",
                    8,
                    vec!["custom-domain".to_string()],
                    "",
                    "d1",
                ),
            )
            .unwrap();

        let event = store.governance_events(1).unwrap().remove(0);
        assert_eq!(event.event_label, "unknown_99");
        assert_eq!(event.subject_type_label, "unknown_9");
        assert_eq!(event.subject_status_label, "unknown_8");

        let subject = store.subject(9, "did:oan:UNKN:subject").unwrap().unwrap();
        assert_eq!(subject.status_label, "unknown_8");
        assert_eq!(subject.authorized_domains, vec!["custom-domain"]);
    }

    #[test]
    fn out_of_order_events_do_not_roll_back_latest_subject_projection() {
        let store = test_store();
        let subject_did = "did:oan:DISC:out-of-order";
        store
            .apply_governance_event(
                &envelope("tx-1", 0, 1),
                &governance_for(
                    1,
                    31,
                    SubjectType::Discovery.code(),
                    subject_did,
                    SubjectStatus::Active.code(),
                    vec!["domain-a".to_string()],
                    "",
                    "d1",
                ),
            )
            .unwrap();
        store
            .apply_governance_event(
                &envelope("tx-3", 0, 3),
                &governance_for(
                    3,
                    34,
                    SubjectType::Discovery.code(),
                    subject_did,
                    SubjectStatus::Active.code(),
                    vec!["domain-c".to_string()],
                    "d2",
                    "d3",
                ),
            )
            .unwrap();
        store
            .apply_governance_event(
                &envelope("tx-2", 0, 2),
                &governance_for(
                    2,
                    33,
                    SubjectType::Discovery.code(),
                    subject_did,
                    SubjectStatus::Suspended.code(),
                    vec!["domain-b".to_string()],
                    "d1",
                    "d2",
                ),
            )
            .unwrap();

        let subject = store
            .subject(SubjectType::Discovery.code(), subject_did)
            .unwrap()
            .unwrap();
        assert_eq!(subject.status_label, "active");
        assert_eq!(subject.authorized_domains, vec!["domain-c"]);
        assert_eq!(subject.last_sequence, 3);

        let status = store.status().unwrap();
        assert_eq!(status.latest_sequence, Some(3));
        assert_eq!(status.latest_event_digest.as_deref(), Some("d3"));
        assert!(status.sequence_gap_detected);
        assert!(status.digest_gap_detected);
        assert_eq!(store.governance_events(10).unwrap().len(), 3);
    }

    #[test]
    fn vc_issuer_lifecycle_is_projected_and_counted() {
        let store = test_store();
        store
            .apply_governance_event(
                &envelope("tx-1", 0, 1),
                &governance_for(
                    1,
                    41,
                    SubjectType::VcIssuer.code(),
                    "did:oan:INVC:test",
                    SubjectStatus::Active.code(),
                    vec![],
                    "",
                    "d1",
                ),
            )
            .unwrap();
        store
            .apply_governance_event(
                &envelope("tx-2", 0, 2),
                &governance_for(
                    2,
                    42,
                    SubjectType::VcIssuer.code(),
                    "did:oan:INVC:test",
                    SubjectStatus::Suspended.code(),
                    vec![],
                    "d1",
                    "d2",
                ),
            )
            .unwrap();
        store
            .apply_governance_event(
                &envelope("tx-3", 0, 3),
                &governance_for(
                    3,
                    43,
                    SubjectType::VcIssuer.code(),
                    "did:oan:INVC:test",
                    SubjectStatus::Active.code(),
                    vec![],
                    "d2",
                    "d3",
                ),
            )
            .unwrap();
        store
            .apply_governance_event(
                &envelope("tx-4", 0, 4),
                &governance_for(
                    4,
                    44,
                    SubjectType::VcIssuer.code(),
                    "did:oan:INVC:test",
                    SubjectStatus::Revoked.code(),
                    vec![],
                    "d3",
                    "d4",
                ),
            )
            .unwrap();

        let subject = store.subject(3, "did:oan:INVC:test").unwrap().unwrap();
        assert_eq!(subject.status_label, "revoked");
        assert_eq!(subject.version, 4);
        let events = store.governance_events(4).unwrap();
        assert_eq!(events[0].event_label, "vc_issuer_revoke");
        assert_eq!(events[3].event_label, "vc_issuer_authorize");
        let summary = store.summary().unwrap();
        assert_eq!(summary.vc_issuer_count, 1);
        assert_eq!(summary.active_vc_issuer_count, 0);
    }

    #[test]
    fn replays_current_genesis_authorize_and_revoke_history() {
        let store = test_store();
        store
            .insert_initialization(
                &envelope("tx-init", 0, 100),
                &BulletinInitializedEvent {
                    tx_digest: None,
                    event_seq: None,
                    checkpoint: None,
                    timestamp_ms: None,
                    root_authority_did:
                        "did:oan:AGRT:ef6acvLB7aJ2WZVGmzb5hy4hwpuNbyh2e1yjWugrQLyEAm".to_string(),
                    meta_admins: vec!["0x1".to_string(); 5],
                    admins: vec!["0x1".to_string(); 5],
                    admin_threshold: 3,
                    publisher: "0x0b2bac7f473b73c37c9ba736e7545df87504028ee0981cd2fed7bfc5130a3c5d"
                        .to_string(),
                    package_address: "0xpackage".to_string(),
                },
            )
            .unwrap();

        let old_registrars = [
            "did:oan:REG:genesis-registrar-1",
            "did:oan:REG:genesis-registrar-2",
            "did:oan:REG:genesis-registrar-3",
        ];
        let new_registrars = [
            "did:oan:INRG:Edi352G96M7kgMB84enoEG2mj8AsDm3u",
            "did:oan:INRG:tnHnr58SjKKMTLrzcYBLaZsPCXBmzWMT",
            "did:oan:INRG:3Bcv7D3G83ccQDRuJ5ucxeXLLTZPwnt4",
        ];
        let old_discoveries = [
            "did:oan:DISC:genesis-discovery-1",
            "did:oan:DISC:genesis-discovery-2",
        ];
        let new_discoveries = [
            "did:oan:INDS:WvG7335ct9cAwtCmmB9FWBeTJzwj9dbM",
            "did:oan:INDS:aWL8xUXFswrAyZahN8hn1Xutx8v3YB5K",
        ];
        let domains = vec![
            "genesis.openagenet.local".to_string(),
            "openagenet.local".to_string(),
        ];

        let mut sequence = 1;
        let mut previous_digest = String::new();
        for did in old_registrars {
            let digest = format!("d{sequence}");
            store
                .apply_governance_event(
                    &envelope(&format!("tx-{sequence}"), 0, sequence),
                    &governance_for(
                        sequence,
                        21,
                        1,
                        did,
                        SubjectStatus::Active.code(),
                        vec![],
                        &previous_digest,
                        &digest,
                    ),
                )
                .unwrap();
            previous_digest = digest;
            sequence += 1;
        }
        for did in old_discoveries {
            let digest = format!("d{sequence}");
            store
                .apply_governance_event(
                    &envelope(&format!("tx-{sequence}"), 0, sequence),
                    &governance_for(
                        sequence,
                        31,
                        2,
                        did,
                        SubjectStatus::Active.code(),
                        domains.clone(),
                        &previous_digest,
                        &digest,
                    ),
                )
                .unwrap();
            previous_digest = digest;
            sequence += 1;
        }
        for did in new_registrars {
            let digest = format!("d{sequence}");
            store
                .apply_governance_event(
                    &envelope(&format!("tx-{sequence}"), 0, sequence),
                    &governance_for(
                        sequence,
                        21,
                        1,
                        did,
                        SubjectStatus::Active.code(),
                        vec![],
                        &previous_digest,
                        &digest,
                    ),
                )
                .unwrap();
            previous_digest = digest;
            sequence += 1;
        }
        for did in new_discoveries {
            let digest = format!("d{sequence}");
            store
                .apply_governance_event(
                    &envelope(&format!("tx-{sequence}"), 0, sequence),
                    &governance_for(
                        sequence,
                        31,
                        2,
                        did,
                        SubjectStatus::Active.code(),
                        domains.clone(),
                        &previous_digest,
                        &digest,
                    ),
                )
                .unwrap();
            previous_digest = digest;
            sequence += 1;
        }
        for did in old_registrars {
            let digest = format!("d{sequence}");
            store
                .apply_governance_event(
                    &envelope(&format!("tx-{sequence}"), 0, sequence),
                    &governance_for(
                        sequence,
                        24,
                        1,
                        did,
                        SubjectStatus::Revoked.code(),
                        vec![],
                        &previous_digest,
                        &digest,
                    ),
                )
                .unwrap();
            previous_digest = digest;
            sequence += 1;
        }
        for did in old_discoveries {
            let digest = format!("d{sequence}");
            store
                .apply_governance_event(
                    &envelope(&format!("tx-{sequence}"), 0, sequence),
                    &governance_for(
                        sequence,
                        35,
                        2,
                        did,
                        SubjectStatus::Revoked.code(),
                        vec![],
                        &previous_digest,
                        &digest,
                    ),
                )
                .unwrap();
            previous_digest = digest;
            sequence += 1;
        }

        let summary = store.summary().unwrap();
        assert_eq!(summary.initialization_count, 1);
        assert_eq!(summary.governance_event_count, 15);
        assert_eq!(summary.registrar_count, 6);
        assert_eq!(summary.discovery_count, 4);
        assert_eq!(summary.active_registrar_count, 3);
        assert_eq!(summary.active_discovery_count, 2);
        assert_eq!(summary.status.latest_sequence, Some(15));
        assert_eq!(summary.status.latest_event_digest.as_deref(), Some("d15"));
        assert!(!summary.status.sequence_gap_detected);
        assert!(!summary.status.digest_gap_detected);

        for did in new_registrars {
            let subject = store.subject(1, did).unwrap().unwrap();
            assert_eq!(subject.status_label, "active");
            assert!(is_subject_authorized(Some(&subject), 1000).authorized);
        }
        for did in new_discoveries {
            let subject = store.subject(2, did).unwrap().unwrap();
            assert_eq!(subject.status_label, "active");
            assert_eq!(subject.authorized_domains, domains);
            assert!(is_subject_authorized(Some(&subject), 1000).authorized);
        }
        for did in old_registrars {
            let subject = store.subject(1, did).unwrap().unwrap();
            assert_eq!(subject.status_label, "revoked");
            assert_eq!(subject.version, 2);
            assert!(!is_subject_authorized(Some(&subject), 1000).authorized);
        }
        for did in old_discoveries {
            let subject = store.subject(2, did).unwrap().unwrap();
            assert_eq!(subject.status_label, "revoked");
            assert_eq!(subject.version, 2);
            assert!(subject.authorized_domains.is_empty());
            assert!(!is_subject_authorized(Some(&subject), 1000).authorized);
        }

        let active_discoveries_for_domain = store
            .subjects(
                Some(2),
                Some(SubjectStatus::Active.code()),
                Some("openagenet.local"),
            )
            .unwrap();
        assert_eq!(active_discoveries_for_domain.len(), 2);
        assert!(
            active_discoveries_for_domain
                .iter()
                .all(|subject| subject.subject_did.starts_with("did:oan:INDS:"))
        );

        let events = store.governance_events(4).unwrap();
        assert_eq!(events[0].event_label, "discovery_revoke");
        assert_eq!(events[0].subject_status_label, "revoked");
        assert_eq!(events[0].sequence, 15);
        assert_eq!(events[3].event_label, "registrar_revoke");
    }

    #[test]
    fn historical_subject_query_selects_the_latest_fact_before_the_requested_time() {
        let store = Store::open_in_memory().unwrap();
        store.migrate().unwrap();
        let did = "did:oan:INRG:history";
        let mut active_event = governance_for(
            1,
            21,
            SubjectType::Registrar.code(),
            did,
            SubjectStatus::Active.code(),
            vec![],
            "",
            "history-1",
        );
        active_event.emitted_at_ms = 1001;
        store
            .apply_governance_event(&envelope("tx-history-1", 0, 1), &active_event)
            .unwrap();
        let mut revoked_event = governance_for(
            2,
            24,
            SubjectType::Registrar.code(),
            did,
            SubjectStatus::Revoked.code(),
            vec![],
            "history-1",
            "history-2",
        );
        revoked_event.emitted_at_ms = 1002;
        store
            .apply_governance_event(&envelope("tx-history-2", 0, 2), &revoked_event)
            .unwrap();

        assert!(store.governance_event_at(1, did, 1000).unwrap().is_none());
        let active = store.governance_event_at(1, did, 1001).unwrap().unwrap();
        assert_eq!(active.sequence, 1);
        assert_eq!(active.subject_status_label, "active");
        let revoked = store.governance_event_at(1, did, 1002).unwrap().unwrap();
        assert_eq!(revoked.sequence, 2);
        assert_eq!(revoked.subject_status_label, "revoked");
        assert!(store.governance_event_at(3, did, 5000).unwrap().is_none());
    }

    #[test]
    fn revocation_projection_covers_historical_state_generations() {
        let mut store = Store::open_in_memory().unwrap();
        store.migrate().unwrap();
        let issuer = "did:oan:INRG:revocation-test";
        let root = "did:oan:ROOT:revocation-test";
        let issuer_key = hex::encode(Sha256::digest(issuer.as_bytes()));

        let mut global = governance_for(
            1,
            ACTION_ROOT_REVOCATION_ADDRESS_SET,
            SubjectType::None.code(),
            root,
            SubjectStatus::None.code(),
            vec![],
            "",
            "revocation-g1",
        );
        global.target_address = "0xabc".to_string();
        let mut global_envelope = envelope("tx-global", 0, 1);
        global_envelope.raw_json = json!({"sender":"0xadmin","transactionIndex":0});
        store
            .apply_event_page(
                "test",
                std::slice::from_ref(&global_envelope),
                &[],
                &[(global_envelope.clone(), global)],
                &[],
                None,
                Some(1),
                1_000,
            )
            .unwrap();

        let mut state_event = governance_for(
            2,
            ACTION_ISSUER_ROOT_PROXY,
            SubjectType::Registrar.code(),
            issuer,
            SubjectStatus::None.code(),
            vec![],
            "revocation-g1",
            "revocation-g2",
        );
        state_event.target_address = ZERO_ADDRESS.to_string();
        let mut state_envelope = envelope("tx-state", 0, 2);
        state_envelope.raw_json = json!({
            "sender":"0xadmin",
            "transactionIndex":0,
            "objectChanges":[{
                "objectId":"0xstate-old",
                "objectType":"0xpackage::bulletin::IssuerRevocationState",
                "json":{
                    "bulletin_id":"0xbulletin",
                    "issuer_key":issuer_key.clone(),
                    "subject_type":1,
                    "authorization_version":1,
                    "publish_mode":1,
                    "issuer_publish_address":ZERO_ADDRESS,
                    "last_sequence":0,
                    "enabled":true,
                    "config_version":1
                }
            }]
        });
        let mut missing_state_change = state_envelope.clone();
        missing_state_change.tx_digest = "tx-state-missing-change".to_string();
        missing_state_change.raw_json = json!({"sender":"0xadmin","transactionIndex":0});
        assert!(
            store
                .apply_event_page(
                    "test",
                    std::slice::from_ref(&missing_state_change),
                    &[],
                    &[(missing_state_change.clone(), state_event.clone())],
                    &[],
                    None,
                    Some(2),
                    2_000,
                )
                .is_err()
        );
        assert!(
            store
                .raw_events(10)
                .unwrap()
                .iter()
                .all(|event| event.tx_digest != "tx-state-missing-change")
        );
        store
            .apply_event_page(
                "test",
                std::slice::from_ref(&state_envelope),
                &[],
                &[(state_envelope.clone(), state_event)],
                &[],
                None,
                Some(2),
                2_000,
            )
            .unwrap();
        assert!(
            store
                .subject(SubjectType::Registrar.code(), issuer)
                .unwrap()
                .is_none()
        );

        let mut revoked_envelope = envelope("tx-revoked", 0, 3);
        revoked_envelope.event_type = "0xpackage::bulletin::CredentialRevoked".to_string();
        revoked_envelope.raw_json = json!({"sender":"0xabc","transactionIndex":0});
        let revoked = CredentialRevokedEvent {
            issuer_state_id: "0xstate-old".to_string(),
            credential_id_digest: "22".repeat(32),
            issuer_sequence: 1,
        };
        let mut unauthorized = revoked_envelope.clone();
        unauthorized.tx_digest = "tx-revoked-unauthorized".to_string();
        unauthorized.raw_json = json!({"sender":"0xdef","transactionIndex":0});
        assert!(
            store
                .apply_event_page(
                    "test",
                    std::slice::from_ref(&unauthorized),
                    &[],
                    &[],
                    &[(unauthorized.clone(), revoked.clone())],
                    None,
                    Some(3),
                    3_000,
                )
                .is_err()
        );
        assert!(
            store
                .raw_events(10)
                .unwrap()
                .iter()
                .all(|event| event.tx_digest != "tx-revoked-unauthorized")
        );
        let mut missing_position = revoked_envelope.clone();
        missing_position.tx_digest = "tx-missing-position".to_string();
        missing_position.raw_json = json!({"sender":"0xabc"});
        assert!(
            store
                .apply_event_page(
                    "test",
                    std::slice::from_ref(&missing_position),
                    &[],
                    &[],
                    &[(missing_position.clone(), revoked.clone())],
                    None,
                    Some(3),
                    3_000,
                )
                .is_err()
        );
        store
            .apply_event_page(
                "test",
                std::slice::from_ref(&revoked_envelope),
                &[],
                &[],
                &[(revoked_envelope.clone(), revoked.clone())],
                None,
                Some(3),
                3_000,
            )
            .unwrap();
        store
            .apply_event_page(
                "test",
                std::slice::from_ref(&revoked_envelope),
                &[],
                &[],
                &[(revoked_envelope.clone(), revoked.clone())],
                None,
                Some(3),
                3_001,
            )
            .unwrap();
        let mut conflicting_replay_envelope = revoked_envelope.clone();
        conflicting_replay_envelope.tx_digest = "tx-revoked-conflict".to_string();
        let conflicting_replay = CredentialRevokedEvent {
            issuer_state_id: "0xstate-old".to_string(),
            credential_id_digest: "23".repeat(32),
            issuer_sequence: 1,
        };
        assert!(
            store
                .apply_event_page(
                    "test",
                    std::slice::from_ref(&conflicting_replay_envelope),
                    &[],
                    &[],
                    &[(conflicting_replay_envelope.clone(), conflicting_replay)],
                    None,
                    Some(3),
                    3_002,
                )
                .is_err()
        );
        assert!(
            store
                .raw_events(10)
                .unwrap()
                .iter()
                .all(|event| event.tx_digest != "tx-missing-position"
                    && event.tx_digest != "tx-revoked-conflict")
        );

        let mut next_generation = governance_for(
            3,
            ACTION_ISSUER_ROOT_PROXY,
            SubjectType::Registrar.code(),
            issuer,
            SubjectStatus::None.code(),
            vec![],
            "revocation-g2",
            "revocation-g3",
        );
        next_generation.target_address = ZERO_ADDRESS.to_string();
        let mut next_envelope = envelope("tx-state-next", 0, 4);
        next_envelope.raw_json = json!({
            "sender":"0xadmin",
            "transactionIndex":0,
            "objectChanges":[{
                "objectId":"0xstate-new",
                "objectType":"0xpackage::bulletin::IssuerRevocationState",
                "json":{
                    "bulletin_id":"0xbulletin","issuer_key":issuer_key,
                    "subject_type":1,"authorization_version":2,"publish_mode":1,
                    "issuer_publish_address":ZERO_ADDRESS,"last_sequence":0,
                    "enabled":true,"config_version":1
                }
            }]
        });
        store
            .apply_event_page(
                "test",
                std::slice::from_ref(&next_envelope),
                &[],
                &[(next_envelope.clone(), next_generation)],
                &[],
                None,
                Some(4),
                4_000,
            )
            .unwrap();

        let result = store
            .revocation_check(issuer, &"22".repeat(32), 4_001)
            .unwrap();
        assert!(result.enabled);
        assert!(result.revoked);
        assert_eq!(result.status, "revoked");
        assert_eq!(result.stream_health, "complete");
        assert_eq!(result.issuer_state_id.as_deref(), Some("0xstate-old"));

        let missing = store
            .revocation_check(issuer, &"33".repeat(32), 4_001)
            .unwrap();
        assert!(!missing.revoked);
        assert_eq!(missing.status, "not_observed");
        let disabled = store
            .revocation_check("did:oan:INRG:not-enabled", &"33".repeat(32), 3_001)
            .unwrap();
        assert!(!disabled.enabled);
        assert_eq!(disabled.stream_health, "not_enabled");

        let mut gap_envelope = envelope("tx-gap-2", 0, 5);
        gap_envelope.event_type = "0xpackage::bulletin::CredentialRevoked".to_string();
        gap_envelope.raw_json = json!({"sender":"0xabc","transactionIndex":0});
        let gap_event = CredentialRevokedEvent {
            issuer_state_id: "0xstate-new".to_string(),
            credential_id_digest: "44".repeat(32),
            issuer_sequence: 2,
        };
        store
            .apply_event_page(
                "test",
                std::slice::from_ref(&gap_envelope),
                &[],
                &[],
                &[(gap_envelope.clone(), gap_event)],
                None,
                Some(5),
                5_000,
            )
            .unwrap();
        let unknown = store
            .revocation_check(issuer, &"33".repeat(32), 5_001)
            .unwrap();
        assert_eq!(unknown.status, "unknown");
        assert_eq!(unknown.stream_health, "gap");
        let issuer_b = "did:oan:INRG:revocation-test-b";
        store
            .conn
            .execute(
                "INSERT INTO issuer_revocation_states
             (issuer_state_id, issuer_did, issuer_key, subject_type, authorization_version,
              bulletin_id, enabled, publish_mode, issuer_publish_address, config_version,
              last_sequence, enable_checkpoint, last_checkpoint, stream_health, last_sync_at_ms)
             VALUES ('0xstate-b', ?1, ?2, 1, 1, '0xbulletin', 1, 1, ?3, 1, 0, 4, 4,
                     'complete', 5000)",
                params![
                    issuer_b,
                    hex::encode(Sha256::digest(issuer_b.as_bytes())),
                    ZERO_ADDRESS,
                ],
            )
            .unwrap();
        let issuer_b_result = store
            .revocation_check(issuer_b, &"66".repeat(32), 5_001)
            .unwrap();
        assert_eq!(issuer_b_result.status, "not_observed");
        assert_eq!(issuer_b_result.stream_health, "complete");
        assert!(
            store
                .revocation_check(issuer, &"22".repeat(32), 5_001)
                .unwrap()
                .revoked
        );

        let mut fill_envelope = envelope("tx-gap-1", 0, 6);
        fill_envelope.event_type = "0xpackage::bulletin::CredentialRevoked".to_string();
        fill_envelope.raw_json = json!({"sender":"0xabc","transactionIndex":0});
        let fill_event = CredentialRevokedEvent {
            issuer_state_id: "0xstate-new".to_string(),
            credential_id_digest: "55".repeat(32),
            issuer_sequence: 1,
        };
        store
            .apply_event_page(
                "test",
                std::slice::from_ref(&fill_envelope),
                &[],
                &[],
                &[(fill_envelope.clone(), fill_event)],
                None,
                Some(6),
                6_000,
            )
            .unwrap();
        let recovered = store
            .revocation_check(issuer, &"33".repeat(32), 6_001)
            .unwrap();
        assert_eq!(recovered.status, "not_observed");
        assert_eq!(recovered.stream_health, "complete");
    }

    #[test]
    fn historical_root_configuration_uses_transaction_order_within_checkpoint() {
        let store = test_store();
        store.migrate().unwrap();
        for (sequence, transaction_index, address, enabled) in [
            (1_u64, 1_u64, "0x1", true),
            (2, 3, "0x2", true),
            (3, 5, ZERO_ADDRESS, false),
        ] {
            store
                .conn
                .execute(
                    "INSERT INTO revocation_global_configs
                 (governance_sequence, checkpoint, transaction_index, event_seq,
                  root_publish_address, enabled, tx_digest)
                 VALUES (?1, 10, ?2, 0, ?3, ?4, ?5)",
                    params![
                        sequence,
                        transaction_index,
                        address,
                        enabled,
                        format!("tx-{sequence}")
                    ],
                )
                .unwrap();
        }
        assert_eq!(
            root_publish_address_at(&store.conn, 10, 2, 0)
                .unwrap()
                .as_deref(),
            Some("0x1")
        );
        assert_eq!(
            root_publish_address_at(&store.conn, 10, 4, 0)
                .unwrap()
                .as_deref(),
            Some("0x2")
        );
        assert!(root_config_enabled_at(&store.conn, 10, 4, 0).unwrap());
        assert!(!root_config_enabled_at(&store.conn, 10, 6, 0).unwrap());
    }

    #[test]
    fn revocation_event_cursor_does_not_skip_events_in_the_same_checkpoint() {
        let store = test_store();
        for (sequence, transaction_index) in [(1_u64, 2_u64), (2, 3)] {
            store
                .conn
                .execute(
                    "INSERT INTO credential_revocations
                 (issuer_state_id, issuer_sequence, issuer_did, issuer_key,
                  credential_id_digest, tx_digest, event_seq, checkpoint,
                  transaction_index, sender, timestamp_ms)
                 VALUES ('0xstate', ?1, 'did:oan:INRG:cursor', ?2, ?3, ?4, 0, 10, ?5,
                         '0x1', 1000)",
                    params![
                        sequence,
                        hex::encode(Sha256::digest(b"did:oan:INRG:cursor")),
                        format!("{sequence:064x}"),
                        format!("tx-{sequence}"),
                        transaction_index,
                    ],
                )
                .unwrap();
        }
        let first = store.revocation_events(None, None, 1).unwrap();
        assert_eq!(first.len(), 1);
        let cursor = (
            first[0].checkpoint,
            first[0].transaction_index,
            first[0].event_seq,
        );
        let second = store.revocation_events(None, Some(cursor), 1).unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].issuer_sequence, 2);
    }
}
