# Bellu Security Knowledge Graph (BSKG)

A lightweight vulnerability intelligence graph. BSKG loads the pinned VulKG
baseline into Neo4j Community, keeps it current through one modular pipeline,
and serves it through a REST API with API-key authentication.

Licensed under Apache-2.0. See `LICENSE` and `NOTICE` (VulKG attribution).

## Architecture

One Go module builds one `bskg` binary. A Docker Compose stack of three
services (`neo4j`, `bskg-api`, `bskg-worker`) runs on one AWS EC2 host.
TODO: expand (see the design document).

## Phases

1. Phase 1: MITRE CWE, NVD, Exploit-DB metadata, REST API, Client UI.
2. Phase 2: OSV, GHSA, CISA KEV, EPSS.
3. Phase 3: CAPEC, ATT&CK, ATLAS links.

Results of each phase are recorded in `docs/phase-results.md`.

## Sources

Every data source, with license, attribution, and permitted use, is listed in
`docs/sources.md`.

## Commands

| Command | Purpose |
| --- | --- |
| `bskg migrate` | Apply schema migrations |
| `bskg validate` | Run integrity validation |
| `bskg sync` | Run a source sync |
| `bskg worker` | Run the build queue and daily schedule |
| `bskg serve` | Run the REST API |
| `bskg apikey create\|revoke <name>` | Manage API keys |

## Bellu Code scan engine
A self-hosted Graph built from this repository serves the Bellu Code scan engine directly through
`POST /v1/advisories/batch` (also `POST /advisories/batch`). Set `vuln.graph_url` to the Graph base URL and use a key
from `bskg apikey create`. `BSKG_BATCH_TIMEOUT` (default `15s`) limits one batch request. Shapes and limits:
`docs/api-shapes.md`.
Build and test: `go build ./...` and `go test ./...`.
Deployment notes: `docs/operations.md`.
