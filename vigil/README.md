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

## Milestone sequence

- **M0 — validate environment:** confirm camera sample, stream codecs/resolution, available CPU/GPU, target inference rate, licensing choice, retention, and AiBoO event contract. Benchmark before promising capacity.
- **M1 — deterministic domain core (started here):** validated normalized polygons, operating-hours schedules, dwell/cooldown rule evaluation, and stable event envelope. Pure Python and unit-testable without camera hardware.
- **M2 — persistence and tenant API:** camera/site/zone/rule/schedule/event/incident models; encrypted stream credentials; RBAC/audit; migrations; retention jobs.
- **M3 — camera pipeline:** isolated RTSP workers, reconnect/health, frame sampler, licensed detector adapter, per-camera tracker, rule engine integration.
- **M4 — evidence and operators:** rolling segment recorder, snapshot/clip evidence, browser playback via MediaMTX/WebRTC or HLS, alert classification, incidents/timeline, health dashboard.
- **M5 — AiBoO outbound integration:** authenticated, tenant/site-bound event delivery with idempotency, retries, replay/dead-letter handling, and integration tests. Correlation logic remains later scope.
- **M6 — staged acceptance:** authorized test cameras only; validate latency, false alerts, low light, disconnect/reconnect, retention/purge, access controls, audit, and failure recovery before production.

## Current implementation

`core/zones.py`, `core/rules.py`, and `core/events.py` provide M1 primitives only. They do **not** open RTSP streams, run an object detector, persist records, record video, host a dashboard, or send events into AiBoO. Those are subsequent milestones, not implied complete by these core tests.

Run the pure domain tests from the repository root:

```bash
python -m unittest discover -s vigil/tests -v
```
