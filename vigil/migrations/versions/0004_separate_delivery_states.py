"""Separate Redis Stream outbox state from AiBoO HTTP delivery state.

Revision ID: 0004_separate_delivery_states
Revises: 0003_evidence_retention_marker
"""
from alembic import op
import sqlalchemy as sa

revision = "0004_separate_delivery_states"
down_revision = "0003_evidence_retention_marker"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    columns = {column["name"] for column in sa.inspect(bind).get_columns("security_events")}
    if "stream_state" not in columns:
        op.add_column("security_events", sa.Column("stream_state", sa.String(16), nullable=False, server_default="pending"))
    if "stream_delivery_attempts" not in columns:
        op.add_column("security_events", sa.Column("stream_delivery_attempts", sa.Integer(), nullable=False, server_default="0"))
    if "stream_last_delivery_error" not in columns:
        op.add_column("security_events", sa.Column("stream_last_delivery_error", sa.Text(), nullable=True))

    # Previous releases shared one state/attempt counter between Redis and HTTP.
    # Preserve whether Redis accepted the event, then safely retry all HTTP posts;
    # AiBoO's unique event ID makes replays idempotent.
    op.execute("""
        UPDATE security_events
        SET stream_state = CASE
                WHEN delivery_state IN ('queued', 'delivered', 'dead_letter') THEN 'queued'
                ELSE 'pending'
            END,
            stream_delivery_attempts = delivery_attempts,
            delivery_state = 'pending',
            delivery_attempts = 0,
            next_delivery_at = NULL,
            last_delivery_error = NULL
    """)


def downgrade():
    bind = op.get_bind()
    columns = {column["name"] for column in sa.inspect(bind).get_columns("security_events")}
    for name in ("stream_last_delivery_error", "stream_delivery_attempts", "stream_state"):
        if name in columns:
            op.drop_column("security_events", name)
