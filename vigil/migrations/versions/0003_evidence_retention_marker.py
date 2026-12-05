"""Track evidence retention purges so expired rows are scanned once.

Revision ID: 0003_evidence_retention_marker
Revises: 0002_event_delivery_retry
"""
from alembic import op
import sqlalchemy as sa

revision = "0003_evidence_retention_marker"
down_revision = "0002_event_delivery_retry"
branch_labels = None
depends_on = None


def upgrade():
    inspector = sa.inspect(op.get_bind())
    columns = {column["name"] for column in inspector.get_columns("security_events")}
    if "evidence_purged_at" not in columns:
        op.add_column("security_events", sa.Column("evidence_purged_at", sa.DateTime(timezone=True), nullable=True))
    indexes = {index["name"] for index in sa.inspect(op.get_bind()).get_indexes("security_events")}
    if "ix_security_events_evidence_purged_at" not in indexes:
        op.create_index("ix_security_events_evidence_purged_at", "security_events", ["evidence_purged_at"])


def downgrade():
    inspector = sa.inspect(op.get_bind())
    indexes = {index["name"] for index in inspector.get_indexes("security_events")}
    if "ix_security_events_evidence_purged_at" in indexes:
        op.drop_index("ix_security_events_evidence_purged_at", table_name="security_events")
    columns = {column["name"] for column in sa.inspect(op.get_bind()).get_columns("security_events")}
    if "evidence_purged_at" in columns:
        op.drop_column("security_events", "evidence_purged_at")
