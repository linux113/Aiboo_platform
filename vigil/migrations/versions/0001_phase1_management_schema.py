"""VIGIL Phase 1 tenant-scoped management and event tables.

Revision ID: 0001_vigil_phase1
Revises:
"""
from alembic import op
from vigil.api.db import Base
from vigil.api import models  # noqa: F401 - register metadata

revision = "0001_vigil_phase1"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    # Initial baseline migration for a new VIGIL database. Subsequent revisions
    # should use explicit Alembic operations and must not rewrite this revision.
    Base.metadata.create_all(bind=op.get_bind())


def downgrade():
    Base.metadata.drop_all(bind=op.get_bind())
