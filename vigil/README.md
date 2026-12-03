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
- **M2 — management API and persistence (started):** tenant-scoped SQLAlchemy models for sites, cameras, schedules, zones, rules, security events, incidents and audit entries; AiBoO JWT verification, per-request entitlement/read-only checks, Fernet-encrypted camera URL storage, and tenant-filtered management endpoints. Sites/cameras/schedules/zones/rules have create/list workflows; cameras, schedules, zones and rules can be updated, cameras/zones/rules deleted; event dispositions and incident status/classification updates are available. Alembic baseline and isolated local Compose skeleton included. Still pending: exercise against actual PostgreSQL/Redis, production health/audit/RBAC review, and build the operator web UI.
- **M3 — camera pipeline (partial):** implemented optional OpenCV RTSP source, a per-camera worker with entitlement fail-closed checks and bounded reconnect, ephemeral per-camera IoU tracker, pluggable detector contract, and an ONNX adapter for an explicitly specified N×6 output. Zone-rule events persist with incident grouping and a Redis Stream outbox that can retry pending entries. Not yet implemented: a supervised process-per-camera manager/config loader, model package/benchmark, camera health persistence, or a verified RTSP run. Model weights are not bundled; licensing and the actual model output must be reviewed before use.
- **M4 — evidence and operators:** rolling segment recorder, snapshot/clip evidence, browser playback via MediaMTX/WebRTC or HLS, alert classification, incidents/timeline, health dashboard.
- **M5 — AiBoO outbound integration (partial):** the AiBoO backend now has API-key-protected entitlement and event-ingress routes; the VIGIL outbox dispatcher delivers queued envelopes over HTTP with idempotency keys, persisted retry backoff, and fail-closed entitlement checks. Backend routes enforce the active/three-day-grace policy and store tenant-scoped, idempotent detections. Automated contract tests cover authentication, grace entitlement, payload validation, deduplication, delivery, and retries. Still pending: durable replay/dead-letter operations, admin key rotation/secret management, subscription-specific VIGIL packaging, and production deployment/security review. Correlation logic remains later scope.
- **M6 — staged acceptance:** authorized test cameras only; validate latency, false alerts, low light, disconnect/reconnect, retention/purge, access controls, audit, and failure recovery before production.

## M2 local setup

1. Copy `.env.example` to `.env` and set private values. `AIBOO_JWT_SECRET` must match the AiBoO backend JWT signing secret; `AIBOO_API_URL` must resolve from the VIGIL container and point to AiBoO's `/api` endpoint. Set `VIGIL_AIBOO_INTERNAL_API_URL` to AiBoO's private VIGIL route base and configure the same independently generated, 32-byte-or-longer `VIGIL_AIBOO_INTERNAL_API_KEY` in AiBoO's `VIGIL_INTERNAL_API_KEY`. Use HTTPS when traffic crosses hosts/networks; the example HTTP URL is only for the same-host private Docker bridge. Generate a Fernet key for `VIGIL_CREDENTIAL_KEY`. Never commit `.env` or put secrets in chat.
2. Start only the isolated VIGIL services: `docker compose up --build -d` from this directory. The API binds to host loopback port 5055; PostgreSQL and Redis are private to the Compose network. Configure a trusted local reverse proxy if browser access is needed; do not expose database/Redis ports.
3. Readiness: `curl http://127.0.0.1:5055/health/ready`. This confirms only service dependencies; it does not prove production hardening.
4. Apply schema changes with `docker compose exec vigil-api alembic upgrade head` (also run automatically at API container startup).
5. API routes are under `/api/v1`; all tenant data uses the authenticated AiBoO organization claim. `POST/PATCH/DELETE` routes check AiBoO entitlement and reject writes during grace; all requests fail closed if AiBoO billing cannot be verified. Viewers are read-only. Camera URLs are Fernet-encrypted and never returned by management routes.

The current code includes an optional RTSP capture adapter and testable processing primitives, but there is no supervised service that loads tenant camera configs, selects a reviewed detector, or starts camera workers. The AiBoO HTTP dispatcher is included as a separate Compose service and consumes already-persisted outbox events; it does not supervise video workers. VIGIL has no evidence recording or operator dashboard. No real RTSP/model run has been performed; do not call it camera-ready or deploy it to production.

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
