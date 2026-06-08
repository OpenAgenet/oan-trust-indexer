<!-- Copyright (c) 2026 OpenAgenet contributors -->
<!--
Initial author: JINLIANG XU
Email: jlxufly@gmail.com
-->

# OAN Trust Indexer

`oan-trust-indexer` is a Rust read-side service for the OpenAgenet on-chain
bulletin. It indexes bulletin contract events, materializes infrastructure
authorization state, and exposes stable OAN HTTP APIs for Root, Registrar,
Discovery, and third-party VC issuer nodes.

The indexer does not hold governance keys and does not submit chain
transactions. It is a read-side projection service.

## License

This governance and trust infrastructure repository is licensed under
`AGPL-3.0-only`. Commercial or alternative licensing may be available from the
project maintainers. Brand and official OpenAgenet / OAN identity rights are
reserved separately.

## Quick Start

```powershell
cargo run -- --config local-indexer.toml init-config
cargo run -- --config local-indexer.toml sync-once
cargo run -- --config local-indexer.toml serve
```

The default generated config points to the current OAN mainnet bulletin package
and uses paginated event queries filtered by the OAN bulletin package, module,
and event types. This is the normal backfill and tailing mode because it only
pays RPC and storage cost for relevant bulletin events.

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
GET  /v1/subjects/{subject_type}/{subject_did}/authorized
GET  /v1/events
GET  /v1/raw-events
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

## Configuration

Generate a local config:

```powershell
cargo run -- --config local-indexer.toml init-config
```

Runtime files such as `local-*.toml` and `data/*.sqlite*` are intentionally
ignored by git.

Important sync fields:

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
