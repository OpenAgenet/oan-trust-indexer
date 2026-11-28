// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use std::path::Path;

use anyhow::Context;
use rusqlite::{Connection, OptionalExtension, params};

use crate::domain::{
    BulletinInitializedEvent, GovernanceExecutionEvent, RawEventRecord, SubjectState,
    SubjectStatus, SubjectType, SuiEventEnvelope, TrustSummary,
};
use crate::event_source::EventCursor;

const ACTION_ROOT_DID_ROTATE: u8 = 51;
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
            "#,
        )?;
        self.add_column_if_missing("bulletin_initializations", "checkpoint", "INTEGER")?;
        self.add_column_if_missing("indexer_state", "event_cursor_tx_digest", "TEXT")?;
        self.add_column_if_missing("indexer_state", "event_cursor_event_seq", "INTEGER")?;
        self.add_column_if_missing("indexer_state", "event_cursor_graphql", "TEXT")?;
        self.add_column_if_missing("indexer_state", "event_source", "TEXT")?;
        self.add_column_if_missing("indexer_state", "root_authority_did", "TEXT")?;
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

        if event.subject_type != SubjectType::None.code()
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

    /// Returns the last governance fact for one exact subject that was
    /// observable no later than `at_ms`. This avoids deriving issuance-time
    /// authorization from a bounded window of unrelated global events.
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

    if event.subject_type != SubjectType::None.code()
        && !event.subject_did.is_empty()
        && subject_tx(conn, event.subject_type, &event.subject_did)?
            .map(|subject| event.sequence > subject.last_sequence)
            .unwrap_or(true)
    {
        upsert_subject_state_tx(conn, event)?;
    }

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
}
