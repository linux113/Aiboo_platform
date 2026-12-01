# Company endpoint enrollment

Company admins can issue one credential per endpoint from **Endpoints → Enroll an endpoint**. Credential management is tenant-scoped; a key belongs to one company and one endpoint. Revoke it from the same panel if the endpoint is retired or the key is exposed.

## Issue and install

1. Sign in to the company workspace and open **Endpoints**.
2. Enter the endpoint ID, platform, and optional label, then choose **Issue key**.
3. Copy the one-time key. It is not stored as plaintext and cannot be shown again. Store it only in the endpoint's local agent configuration; do not include it in a command, ticket, screenshot, or chat.
4. Enter the backend's plain-HTTP address in the enrollment panel's **Server address** field.
5. Configure the endpoint with the displayed backend URL and the one-time endpoint credential. Keep the credential out of command-line arguments and screenshots; paste it only into the local agent configuration prompt or file.

The endpoint ID must match the value issued in the dashboard. In the current Windows installer, `configure.ps1` does not declare an `-EndpointName` parameter: after its interactive setup, set `endpoint_name` in the local `config.ini` to the issued endpoint ID. Linux passes its endpoint ID through `--name`. The endpoint configuration contains the credential and should remain readable only by the local account that runs the agent.

## License behavior and grace period

Tenant agents call `/api/agent/license-heartbeat` every 15 seconds. Each successful heartbeat returns a 60-second HS256-signed lease bound to the tenant, credential, endpoint, entitlement state, and feature flags. The lease is signed with that endpoint's high-entropy enrollment credential; the agent verifies the signature and endpoint binding locally. New agent telemetry requests also send the lease, which the backend validates. HTTPS is strongly recommended for production agent traffic; do not put credentials in screenshots, tickets, URLs, or chat.

At paid-period end, a **3-day restricted grace period** begins automatically:

- Company users may read existing workspace data and access Billing/renewal; workspace changes are blocked.
- The agent continues detection and telemetry reporting.
- Response actions, playbooks, and custom integrations are disabled.
- Renewal during grace restores the paid state when payment is provider-confirmed.

After grace ends, dashboard access and non-heartbeat agent traffic are blocked. The minimal license heartbeat remains available and returns `active: false`, allowing the agent to stop work while still checking for renewal. If heartbeat/lease verification fails, the agent fails closed. Credential revocation blocks that endpoint immediately.

Tenant endpoints use the REST command queue (not the legacy shared Socket.IO channel). Commands remain tenant- and endpoint-bound and are only available when the subscription and plan permit response actions. During grace, the agent may report findings but cannot execute or poll response commands.

## Safe expiry verification

Run automated backend tests and the agent's `test_licensing.py` tests first. For a live Windows/Linux agent check, use only a disposable local test database, test company, and test endpoint credential. Never backdate the paid workspace or production subscription. Verify the heartbeat reports `access: grace` and the agent keeps detections/reporting active while response actions are disabled; then use a test-only date more than 3 days in the past to verify `active: false` and that the agent pauses. Restore or discard the test database after the drill.

A guarded fixture helper is available at `backend/expiry-test-fixture.js`. It refuses to connect unless the MongoDB hostname is loopback, the database name ends in `_expiry_test`, and `AIBOO_EXPIRY_TEST_MODE` is explicitly set to `I_UNDERSTAND_TEST_DATABASE_ONLY`. It creates only records prefixed `expiry-test-`, never charges a payment, and supports `create`, `status`, `grace`, `expired`, `restore`, and `cleanup`. Treat the printed owner password and agent credential as secrets; the tool shows them once so they can be entered locally.
