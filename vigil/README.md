# VIGIL Phase 1 — implementation status

VIGIL is a physical-security service integrated with AiBoO, not a replacement for AiBoO's security OS. The supplied whiteboard maps to this flow:

```text
RTSP/ONVIF cameras -> VIGIL ingest/detector/tracker -> zone/rule engine
                                              -> evidence + VIGIL alerts/incidents
                                              -> shared security event envelope -> AiBoO
TriGate/AiBoO security events -> AiBoO (future correlation consumes VIGIL envelope)
```

## Phase 1 boundaries

The attached PRD's full Phase 1 includes secure camera onboarding; resilient stream ingest; browser-safe live video via a media gateway; person/vehicle detection and per-camera temporary tracks; normalized polygon zones and schedule rules; event snapshots and pre/post-roll clips; alert acknowledgement/classification; rule-based incidents; health and audit views; role scoping; and an outbound event feed to AiBoO. Facial recognition, identity/plate tracking, cross-camera person association, PPE/fire analytics, natural-language search, and actual cyber-physical correlation are explicitly out of scope.

Do not deploy this service against production cameras until privacy permission, signage, retention policy, credential handling, detector/model licensing, and security review are approved. RTSP URLs and credentials must never appear in logs or API responses. The PRD's performance figures are targets, not measured guarantees. YOLO/Ultralytics licensing requires a decision; the detector should remain pluggable and must not silently bundle a model with unresolved licensing.

## Milestones

- **M0 — validate environment:** confirm authorized camera sample, stream codecs/resolution, available CPU/GPU, target inference rate, detector licensing, retention, and AiBoO event contract. Benchmark before promising capacity.
- **M1 — deterministic domain core:** normalized polygon geometry, operating-hours schedules, dwell/cooldown rule evaluation, and identity-free event envelope. Implemented and unit-tested.
- **M2 — management API and persistence (started):** tenant-scoped SQLAlchemy models for sites, cameras, schedules, zones, rules, security events, incidents and audit entries; AiBoO JWT verification, per-request entitlement/read-only checks, Fernet-encrypted camera URL storage, and tenant-filtered management endpoints. Sites/cameras/schedules/zones/rules support create/list/edit/delete flows; destructive deletes reject resources that still have dependent records. Site timezone changes are blocked while schedules exist. Camera stream secrets are never returned and can only be replaced by an explicit new URL. Event dispositions and incident status/classification updates are available. Alembic baseline and isolated local Compose skeleton included. The AiBoO configuration panel now manages all five resource types; real PostgreSQL/Redis deployment validation and production health/audit/RBAC review remain pending.
- **M3 — camera pipeline (partial):** implemented optional OpenCV RTSP source, process-per-camera supervision with configuration reload, entitlement fail-closed checks, bounded reconnect, ephemeral per-camera IoU tracking, pluggable detector contract, and an ONNX adapter for an explicitly specified N×6 output. Camera status/frame health persist to VIGIL SQL; zone-rule events persist with incident grouping and a Redis Stream outbox. The worker image/profile is opt-in and disabled by default. Still pending: reviewed/licensed model package and benchmark, privacy/security approval, real RTSP acceptance, and operational soak testing. Model weights are not bundled.
- **M4 — evidence and operators (partial):** encrypted snapshots plus bounded pre/post-roll MP4 clips from sampled worker frames; tenant-authorized, audited evidence retrieval; configurable evidence retention with a purge job; event classification/acknowledgement, incident timeline/status and camera-health operations panel in AiBoO. An opt-in MediaMTX HLS gateway now issues short-lived camera/tenant-bound grants and proxies every playlist/segment through VIGIL; media-server ports are not published and grants are sent in authorization headers, not URLs. Still pending: live playback against an authorized camera/browser, formal retention approval, scale review, and deployment acceptance.
- **M5 — AiBoO outbound integration (partial):** the AiBoO backend has API-key-protected entitlement and event-ingress routes; the VIGIL outbox dispatcher delivers envelopes over HTTP (including events whose Redis enqueue is pending) with independent Redis/HTTP delivery state, idempotency keys, persisted retry backoff, fail-closed entitlement checks, and a dead-letter threshold. Tenant admins/analysts can inspect and audit replay of dead-letter events. Backend routes enforce the active/three-day-grace policy and store tenant-scoped, idempotent detections. Automated contract tests cover authentication, grace entitlement, payload validation, deduplication, delivery, retry and replay. Still pending: admin key rotation/secret management, production deployment/security review, cross-service operational alerting, and staged acceptance. Correlation logic remains later scope.
- **M6 — staged acceptance:** authorized test cameras only; validate latency, false alerts, low light, disconnect/reconnect, retention/purge, access controls, audit, and failure recovery before production.

## M2 local setup

1. Copy `.env.example` to `.env` and set private values. `AIBOO_JWT_SECRET` must match the AiBoO backend JWT signing secret; `AIBOO_API_URL` must resolve from the VIGIL container and point to AiBoO's `/api` endpoint. Set `VIGIL_AIBOO_INTERNAL_API_URL` to AiBoO's private VIGIL route base and configure the same independently generated, 32-byte-or-longer `VIGIL_AIBOO_INTERNAL_API_KEY` in AiBoO's `VIGIL_INTERNAL_API_KEY`. Use HTTPS when traffic crosses hosts/networks; the example HTTP URL is only for the same-host private Docker bridge. Generate separate Fernet keys for `VIGIL_CREDENTIAL_KEY` and `VIGIL_EVIDENCE_KEY`, plus a separate random `VIGIL_MEDIAMTX_API_PASSWORD` for the private media-control API. Set `VIGIL_EVIDENCE_RETENTION_DAYS` only after an approved retention policy. Never commit `.env` or put secrets in chat.
2. Start only the isolated VIGIL services: `docker compose up --build -d` from this directory. The API binds to host loopback port 5055; PostgreSQL and Redis are private to the Compose network. Configure a trusted local reverse proxy if browser access is needed; do not expose database/Redis ports.
3. Readiness: `curl http://127.0.0.1:5055/health/ready`. This confirms only service dependencies; it does not prove production hardening.
4. Apply schema changes with `docker compose exec vigil-api alembic upgrade head` (also run automatically at API container startup).
5. API routes are under `/api/v1`; all tenant data uses the authenticated AiBoO organization claim. `POST/PATCH/DELETE` routes check AiBoO entitlement and reject writes during grace; all requests fail closed if AiBoO billing cannot be verified. Viewers are read-only. Camera URLs are Fernet-encrypted and never returned by management routes.
6. Browser live view is disabled by default. After security review, generate a separate signing secret for `VIGIL_LIVE_TOKEN_SECRET`, set `VIGIL_LIVE_ENABLED=true`, configure `VIGIL_CORS_ORIGINS` for the exact AiBoO origin (or use the same-origin proxy), and restart the API. MediaMTX is private to the dedicated Docker media network, its control API has a separate Basic-auth secret, and no media ports are published. Restrict the host's camera-egress network to authorized camera subnets. The browser receives only a short-lived camera-scoped grant in an Authorization header; it never receives RTSP credentials or direct MediaMTX access. `/health/ready` checks MediaMTX when live viewing is enabled. When turning live viewing off, also restart MediaMTX to clear its in-memory dynamic camera paths.

A process-per-camera supervisor and optional camera-worker image are included, but camera workers require explicit opt-in (`VIGIL_WORKER_ENABLED=true` plus the `camera-workers` Compose profile), an externally supplied reviewed detector model, and an evidence encryption key. Do not enable them against real streams until privacy permission, signage, retention, licensing and security reviews are complete. The AiBoO HTTP dispatcher is a separate service and consumes persisted outbox events; it does not supervise video workers. Evidence playback is limited to authorized event snapshots and clips. The VIGIL operator panel is embedded in AiBoO's Surveillance screen when `VITE_VIGIL_API_URL` points to the VIGIL API or its same-origin reverse-proxy path. No real RTSP/model run has been performed; do not call it camera-ready or deploy it to production.

Optional OpenCV/ONNX camera dependencies are separate from the API image:

```bash
python -m pip install -r vigil/requirements-camera.txt
```

That installs runtime libraries only; it does not provide detector weights. Bring only a model whose license and N×6 output contract have been reviewed. Do not use customer camera streams until the remaining worker supervision and credential-safe logging review is complete.

Run the pure domain tests from the repository root:

```bash
python -m unittest discover -s vigil/tests -p 'test_domain.py' -v
```

Run the full VIGIL test suite (includes API tests) from the repository root after installing development requirements:

```bash
python -m pip install -r vigil/requirements-dev.txt
PYTHONPATH=. pytest -q vigil/tests
```
