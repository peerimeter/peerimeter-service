# Endpoint recovery audit events

This is the version 1 contract for the PostgreSQL endpoint recovery audit trail.
It describes diagnostic history. Current peer registrations and local
WireGuard state remain the sources of current configuration and health.

## Event envelope

| Field | Value |
| --- | --- |
| `version` | Event schema version, initially `1`. |
| `event_id` | Opaque 128-bit identifier formatted as 32 lowercase hex digits. The producer reuses it for retries. The store deduplicates by network, origin, producer identity, and event ID. |
| `kind` | Event name from the table below. |
| `network_id`, `node_id` | Stable network ID and the node whose activity the event describes. |
| `peer_node_id` | Other node in a peer-specific event. The store derives the ordered pair from the two IDs for queries. |
| `origin` | `service` for a direct service observation or `agent` for an agent report. Assigned by the service. |
| `direction` | `node_to_peer` for directional verification and health reports. The reverse observation is recorded with the node IDs exchanged. |
| `occurred_at` | UTC timestamp from the producer. |
| `received_at` | UTC timestamp assigned by the service. |
| `sync_id` | Opaque 128-bit identifier generated at sync start and carried through registration, peer-list delivery, and reconciliation. |
| `attempt_id` | Opaque identifier for the pair and its endpoint revisions. Both participants use it to report results. Each retry window gets its own ID and can reference `previous_attempt_id`. |
| `endpoint_revision`, `peer_endpoint_revision` | Independently generated opaque candidate revisions for the respective node IDs. A new registration gets fresh revisions. Omit when unavailable. |
| `peer_list_revision` | Opaque version of the exact peer configuration returned to the agent. Required on peer-list delivery. |
| Event data | Allowlisted fields such as `result`, `state`, `evidence`, `endpoint`, and `handshake_at`. |

The initial wire format uses UTC RFC 3339 timestamps. An attempt binds both
endpoint revisions at request time. A newer endpoint revision can supersede
the attempt. An earlier result remains attributable to its original revision.
Each revision is independently generated and remains unique across
delete and re-enroll operations.

The service derives the producer identity from the event origin. Service
events use one logical producer per network across replicas and restarts.
Agent reports use the node ID validated within the authenticated network.
These identities stay stable across process restarts. An agent that retries
a report after restarting must reuse the original event ID.

## Event kinds

| Kind | Origin | Correlation | Details |
| --- | --- | --- | --- |
| `registration_accepted`, `registration_rejected` | Service | Sync ID when present | Result code such as `accepted`, `endpoint_conflict`, or `invalid_registration`. |
| `sync_started`, `sync_finished` | Agent | Sync ID | Bounded outcome code, such as `applied`, `registration_failed`, `peer_fetch_failed`, or `reconcile_failed`. |
| `endpoint_candidate_changed` | Service | Sync ID when present, endpoint revision | Canonical old and new IP:port, observation source, and agent observation time when available. The service attests to the registration change. |
| `peer_list_delivered` | Service | Sync ID when present, peer-list revision | Peer count. Agent reconciliation is recorded separately. |
| `attempt_requested`, `attempt_delivered` | Service | Peer IDs, attempt ID, both endpoint revisions | A delivery record describes the offer prepared for an individual recipient. |
| `attempt_started`, `attempt_retry_requested`, `attempt_timed_out`, `attempt_cancelled` | Agent | Peer IDs, attempt ID, available endpoint revisions | A retry may reference the preceding attempt. |
| `peer_verification_reported` | Agent | Peer IDs, attempt ID when scheduled, both endpoint revisions when available | Verification result, evidence when reported, effective endpoint, and handshake time if observed. |
| `peer_health_changed` | Agent | Peer IDs, attempt ID when applicable | Previous and current health state, evidence code, and evidence observation time. |
| `recovery_finished` | Agent | Sync ID and attempt ID when applicable | Action and bounded outcome code for endpoint refresh, reconciliation, or coordinated verification. |

Agent events describe what the agent reported. An accepted STUN candidate
records publication of an observed mapping. The verification report carries
the agent's directional handshake or probe evidence.

## Storage and queries

Query `GET /api/v1/networks/{networkID}/audit-events` with `node_id`, `from`,
and `to` (RFC 3339). Add `peer_id` for the unordered pair timeline. The query
returns up to 200 records in append order. While `more` is true, supply
`after=next_after` and the same `until` watermark returned by the first page.
Set `order=desc` to read newest events first; while `more` is true, continue
with `before=next_before` and the same `until` watermark. Ascending append order
remains the default.
For incremental reads, omit `until` and continue after the last receipt ID.
Per-network appends serialize visibility, so new commits enter after the
pagination watermark. Retention is 30 days with a query range of seven days.
Candidate revisions and their audit records commit together in PostgreSQL.

Agents submit batches of up to 128 typed events to
`PUT /api/v1/networks/{networkID}/nodes/{nodeID}/audit-events`. The service
limits agent ingestion to 2,048 events per network per minute.
Timeline reads require operator authentication. Agent writes require a valid
network enrollment credential and validate both node IDs. Because
enrollment credentials are shared within a network, an agent report does not
establish the reporting node's cryptographic identity.

Validate endpoint fields as IP:port values and accept only allowlisted types
and reason codes. Leave request bodies, arbitrary error text, private keys,
enrollment tokens, API credentials, and unrelated personal data out of the
stored event.

## Recovery and live health

A new node must first register without `endpoint_candidate`, then submit the
candidate in a subsequent registration. Registration accepts an optional
`endpoint_candidate` object with `endpoint`, `observed_at`, and `source` set to
`"standalone_stun"` or `"wireguard_socket_stun"`. The latter means the agent
observed the mapping from the active WireGuard UDP socket. An optional
`wireguard_endpoint` uses the observed IP with the agent's expected
WireGuard port. The service records the observation, revision, and receipt
time, with at most one new revision per node every two minutes.
`GET /api/v1/networks/{networkID}/nodes/{nodeID}/endpoint-recovery` returns
pair offers from recent candidates and the server time. Both peers receive
the same attempt ID and window. At startup an agent can use `history=1` to
recover its own previous endpoint hints from the last 24 hours. A verified hint
still requires a fresh handshake. An unverified attempt completed within the
last 24 hours may receive one retry offer after one minute when its recorded
endpoint revisions and peer keys still match current registrations. The offer
carries the original completion time and endpoint so the agent can accept only
a handshake observed later on that same endpoint. Each retry has a new attempt
ID linked to the preceding attempt; the audit flow prevents another retry for
that attempt.

`PUT /api/v1/networks/{networkID}/nodes/{nodeID}/peer-health` replaces the
reporting node's current directional observations. Operators read them with
`GET /api/v1/networks/{networkID}/peer-health`. Reports expire after 60
seconds, and an authenticated WireGuard handshake expires as evidence after
three minutes. The service stores these as agent reports.
Report keys bind each observation to the current WireGuard registrations.
Health audit transitions have a bounded in-memory retry queue on the agent.
An agent outage or restart can leave gaps in agent-reported events.

These endpoints require PostgreSQL. The file configuration backend continues
serving ordinary enrollments and syncs.
