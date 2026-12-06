"""Add events.enrichment and a GIN index on events.iocs.

The enrichment column keeps our threat-intel output separate from the
client's raw_event; the GIN index serves correlation's JSONB containment
lookups (iocs -> 'src_ips' @> '["1.2.3.4"]').

Written with IF NOT EXISTS because, before migrations existed, the app
added both at startup; databases from that period already have them.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-06
"""
from typing import Sequence, Union

from alembic import op

revision: str = "0002"
down_revision: Union[str, None] = "0001"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("ALTER TABLE events ADD COLUMN IF NOT EXISTS enrichment JSONB")
    op.execute("CREATE INDEX IF NOT EXISTS ix_events_iocs_gin ON events USING gin (iocs)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_events_iocs_gin")
    op.execute("ALTER TABLE events DROP COLUMN IF EXISTS enrichment")
