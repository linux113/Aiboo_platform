"""Add retry scheduling to the AiBoO event outbox.

Revision ID: 0002_event_delivery_retry
Revises: 0001_vigil_phase1
"""
from alembic import op
import sqlalchemy as sa

revision = "0002_event_delivery_retry"
down_revision = "0001_vigil_phase1"
branch_labels = None
depends_on = None


def upgrade():
    # 0001 uses Base.metadata.create_all; fresh databases may already have this
    # column/index. Guard so both fresh and upgraded installs are supported.
    inspector = sa.inspect(op.get_bind())
    columns = {column["name"] for column in inspector.get_columns("security_events")}
    if "next_delivery_at" not in columns:
        op.add_column("security_events", sa.Column("next_delivery_at", sa.DateTime(timezone=True), nullable=True))
    indexes = {index["name"] for index in sa.inspect(op.get_bind()).get_indexes("security_events")}
    if "ix_security_events_next_delivery_at" not in indexes:
        op.create_index("ix_security_events_next_delivery_at", "security_events", ["next_delivery_at"])
    op.execute("UPDATE security_events SET next_delivery_at = CURRENT_TIMESTAMP WHERE delivery_state = 'queued' AND next_delivery_at IS NULL")


def downgrade():
    inspector = sa.inspect(op.get_bind())
    indexes = {index["name"] for index in inspector.get_indexes("security_events")}
    if "ix_security_events_next_delivery_at" in indexes:
        op.drop_index("ix_security_events_next_delivery_at", table_name="security_events")
    columns = {column["name"] for column in sa.inspect(op.get_bind()).get_columns("security_events")}
    if "next_delivery_at" in columns:
        op.drop_column("security_events", "next_delivery_at")
