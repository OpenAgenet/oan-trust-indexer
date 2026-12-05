<!-- Copyright (c) 2026 OpenAgenet contributors -->
<!--
Initial author: JINLIANG XU
Email: jlxufly@gmail.com
-->

# OAN Trust Indexer

[English](README.md) | [简体中文](README.zh-CN.md)

`oan-trust-indexer` is a Rust read-side service for the OpenAgenet (OAN)
on-chain bulletin in the Internet of Agents (IoA). It indexes blockchain
governance events, materializes infrastructure authorization state, and exposes
stable OAN HTTP APIs for Root, Registrar, Discovery, and third-party VC issuer
nodes.

The indexer does not hold governance keys and does not submit chain
transactions. It is a read-side projection service.

Within OAN, the indexer is the bridge between blockchain governance and runtime
trust decisions. Service nodes use its projection together with Root-issued
authorization credentials; the indexer alone does not make a node fully
trusted.

The service exists so every runtime consumer does not need to embed a Sui
client, replay governance history, understand package upgrades, or maintain its
own event cursor. It converts chain-specific events into stable, subject-oriented
HTTP projections while retaining source sequence, transaction, digest, time,
freshness, and gap information for independent review.

Root uses the projection when issuing or evaluating infrastructure authority;
Registrar and Discovery nodes use it when interpreting current and historical
authorization; Identity Runtime can combine it with VC status during VP
verification; and operations tooling uses it to compare chain state with the
network's active configuration.

The indexer is suitable for the official network and for third-party operators
that need their own governance read surface. Running an indexer does not grant
governance or node authority: it provides a verifiable read model whose
freshness and completeness remain visible to the caller.

## Current Capabilities

- Sui event-query synchronization with cursor persistence
- checkpoint-audit synchronization for historical and recovery checks
- current and historical infrastructure authorization projections
- Registrar, Discovery, and third-party VC issuer views
- credential-revocation event projection and issuer sequence tracking
- support for original and upgraded Sui package event identifiers
- health, freshness, gap, and synchronization diagnostics
- typed configuration with offline validation and redacted inspection

Two complementary synchronization modes are implemented. Event-query mode is
the normal low-latency path and persists a paginated event cursor. Checkpoint
audit mode scans accepted emitting packages through Sui gRPC and is used for
historical reconstruction, gap investigation, and upgrade verification. Both
paths feed the same deterministic projection and raw-event evidence store.

The authorization projection supports current and point-in-time questions for
one exact subject. Callers can determine whether a Registrar, Discovery node,
or VC issuer was governance-active at credential issuance and whether it is
active now, without inferring subject history from a bounded page of unrelated
events.

The credential-revocation projection records the issuer, credential identifier
digest, monotonic issuer sequence, transaction and event position needed to
answer revocation checks. It does not become a credential repository: complete
VC retrieval remains the responsibility of the issuing Registrar or VC issuer.

Health and status outputs expose the active source mode, cursor, last sync,
latest governance sequence, accepted package set, digest-gap indicators, and
checkpoint lag. Runtime consumers can therefore fail closed on stale or
incomplete evidence instead of treating any HTTP response as current trust.

## Quick Start

```powershell
cargo run -- --config local-indexer.toml init-config
cargo run -- --config local-indexer.toml sync-once
cargo run -- --config local-indexer.toml serve
```

The default generated config points to the original OAN mainnet bulletin event
type package and uses paginated event queries filtered by bulletin event types.
After an upgradeable Sui package is upgraded, governance Move calls use the
current package ID, but emitted event types still use the original defining
package ID. Keep `chain.package_id` on the original event-type package for
event-query indexing, or set `chain.event_type_package_id` explicitly when
`chain.package_id` points to the current operational package. In
`checkpoint_audit` mode, include both the original and upgraded package IDs in
`chain.emitting_package_ids` so upgraded governance events are accepted.

## HTTP API

```text
GET  /health
GET  /v1/summary
GET  /v1/status
GET  /v1/initializations
GET  /v1/subjects
GET  /v1/registrars
GET  /v1/discoveries
GET  /v1/vc-issuers
GET  /v1/subjects/{subject_type}/{subject_did}
GET  /v1/subjects/{subject_type}/{subject_did}/governance-active
GET  /v1/subjects/{subject_type}/{subject_did}/governance-at?at_ms={unix_ms}
GET  /v1/subjects/{subject_type}/{subject_did}/authorized
GET  /v1/events
GET  /v1/raw-events
GET  /v1/revocations/check?issuer_did={did}&credential_id_digest={digest}
GET  /v1/revocations/events
POST /v1/admin/sync-once
```

Subject type codes:

- `1`: Registrar
- `2`: Discovery
- `3`: VC issuer

`/governance-active` is the preferred authorization-state endpoint for service
nodes. It reports the current chain governance projection only. A service node
that needs to decide whether another infrastructure node is fully authorized
must still verify the Root-issued authorization VC and combine that result with
the chain governance state. `/authorized` is kept as an alias for existing local
tools, but it has the same chain-state-only scope.

`/governance-at` returns the latest governance event for one exact subject that
was observable at or before the requested Unix millisecond timestamp. It is a
read-only historical projection for issuance-time credential checks and avoids
inferring one subject's history from a bounded page of unrelated global events.
The response includes the event sequence, digest, effective window and source;
callers must still combine it with `/health` freshness and gap information.

## Configuration

Generate a local config:

```powershell
cargo run -- --config local-indexer.toml init-config
```

Runtime files such as `local-*.toml` and `data/*.sqlite*` are intentionally
ignored by git.

Important sync fields:

- `chain.package_id`: the bulletin package used by this indexer config. For an
  upgraded package, this can be the current package ID.
- `chain.event_type_package_id`: optional event struct defining package. Sui
  upgradeable package events keep the original package in the event type.
- `chain.emitting_package_ids`: optional accepted event emitting packages,
  useful for checkpoint audit after package upgrades.
- `sync.event_source = "event_query"`: default mode. It queries bulletin events
  by package/module/event type with paginated cursors and persists the event
  cursor after applying the page.
- `sync.event_source = "checkpoint_audit"`: fallback/audit mode. It scans
  checkpoints through Sui gRPC with worker concurrency, retries, rate limiting,
  and batch page commits.
- `sync.event_page_size`: event-query page size.
- `sync.max_pages_per_sync`: maximum pages consumed by one `sync-once` call.
- `sync.checkpoint_workers`: concurrent checkpoint workers in audit mode.

`/v1/status` reports the stored event cursor, legacy checkpoint cursor, source
mode, latest governance sequence, digest-gap flags, and last sync time.
`sync-once` additionally reports page count, checkpoint count, RPC request
count, written raw events, decoded projection events, and checkpoint lag when
the active cursor is checkpoint based.


## Typed configuration and offline checks

The service loads one UTF-8 TOML file. Precedence is code defaults, TOML,
legacy database-pool environment variables (where applicable), then `OAN_INDEXER__...`
scalar environment overrides. `--config` selects the file; it does not silently
create one when missing. Unknown fields, duplicate aliases, invalid types and
invalid runtime capacities are rejected. Configuration changes require restart.

```text
oan-trust-indexer --config configs/mainnet.example.toml check-config
oan-trust-indexer --config configs/mainnet.example.toml print-effective-config
```

These commands run without starting Tokio, opening a database, reading identity
material, connecting upstream, creating directories or writing runtime state.
The effective-config command prints redacted JSON plus per-field sources;
it is for inspection, not a round-trippable deployment file. URLs/endpoints and
tokens are hidden. Preserve the original protected configuration for deployment.

Existing `init-config`, `sync-once`, `serve`, `-c`/`--config` and
`OAN_INDEXER_CONFIG` remain supported. For example,
`OAN_INDEXER__SYNC__POLL_INTERVAL_MS=10000` overrides a scalar setting.
`[runtime.tokio]` supports optional `worker_threads`, `thread_stack_size_mib`
and `max_blocking_threads`; absent fields preserve Tokio defaults.
The SQLite path stays relative to the process working directory (not the TOML).
No SQLx pool or DID verification runtime is added. `chain.request_timeout_ms`
continues to apply to event-query HTTP requests, not to the existing gRPC client.
Contract consistency tests require the sibling `oan-bulletin-contracts` repository.

## Build and Test

```powershell
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```

## License

This governance and trust infrastructure repository is licensed under
`Apache-2.0`. Brand and official OpenAgenet (OAN) identity rights are reserved
separately.
