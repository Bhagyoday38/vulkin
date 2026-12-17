"""Add scoring, landscape, scanning, asset and response features.

Revision ID: 0002_management_features
Revises: 0001_initial
Create Date: 2026-12-07
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0002_management_features"
down_revision: Union[str, None] = "0001_initial"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("cve_records", sa.Column("vendor", sa.String(length=256), nullable=True))
    op.add_column("cve_records", sa.Column("product", sa.String(length=256), nullable=True))
    op.add_column(
        "cve_records",
        sa.Column("confidence_score", sa.Float(), server_default="0", nullable=False),
    )
    op.add_column(
        "cve_records",
        sa.Column("patch_now", sa.Boolean(), server_default=sa.false(), nullable=False),
    )
    op.add_column(
        "cve_records",
        sa.Column(
            "scoring_metadata",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
    )
    op.create_table(
        "intel_snapshots",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("cve_id", sa.String(length=32), nullable=True),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column("previous_hash", sa.String(length=64), nullable=True),
        sa.Column("changed", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("data", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_intel_snapshots_cve_id", "intel_snapshots", ["cve_id"])
    op.create_index("ix_intel_snapshots_source", "intel_snapshots", ["source"])
    op.create_table(
        "dependency_scans",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("source_name", sa.String(length=256), nullable=False),
        sa.Column("scanned_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("findings", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("summary", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "assets",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=256), nullable=False),
        sa.Column("asset_type", sa.String(length=64), nullable=False),
        sa.Column("platform", sa.String(length=128), nullable=True),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("risk_score", sa.Float(), server_default="0", nullable=False),
        sa.Column("metadata_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "installed_software",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("asset_id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=512), nullable=False),
        sa.Column("version", sa.String(length=256), nullable=False),
        sa.Column("ecosystem", sa.String(length=64), nullable=True),
        sa.Column("purl", sa.String(length=1024), nullable=True),
        sa.Column("cpe", sa.String(length=1024), nullable=True),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("asset_id", "purl", name="uq_installed_software_asset_purl"),
    )
    op.create_index("ix_installed_software_asset_id", "installed_software", ["asset_id"])
    op.create_index("ix_installed_software_purl", "installed_software", ["purl"])
    op.create_index("ix_installed_software_cpe", "installed_software", ["cpe"])
    op.create_table(
        "indicator_investigations",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("indicator", sa.String(length=2048), nullable=False),
        sa.Column("indicator_type", sa.String(length=32), nullable=False),
        sa.Column("investigated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("report", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_indicator_investigations_indicator", "indicator_investigations", ["indicator"])
    op.create_table(
        "watchlists",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=256), nullable=False),
        sa.Column("item_type", sa.String(length=32), nullable=False),
        sa.Column("item_value", sa.String(length=1024), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_watchlists_item_value", "watchlists", ["item_value"])
    op.create_table(
        "decision_ledger",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("owner", sa.String(length=256), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["cve_id"], ["cve_records.cve_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_decision_ledger_cve_id", "decision_ledger", ["cve_id"])
    op.create_table(
        "notification_deliveries",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("channel", sa.String(length=32), nullable=False),
        sa.Column("subject", sa.String(length=512), nullable=False),
        sa.Column("alert_key", sa.String(length=128), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("sent_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("channel", "alert_key", name="uq_notification_channel_alert"),
    )


def downgrade() -> None:
    op.drop_table("notification_deliveries")
    op.drop_index("ix_decision_ledger_cve_id", table_name="decision_ledger")
    op.drop_table("decision_ledger")
    op.drop_index("ix_watchlists_item_value", table_name="watchlists")
    op.drop_table("watchlists")
    op.drop_index("ix_indicator_investigations_indicator", table_name="indicator_investigations")
    op.drop_table("indicator_investigations")
    op.drop_index("ix_installed_software_cpe", table_name="installed_software")
    op.drop_index("ix_installed_software_purl", table_name="installed_software")
    op.drop_index("ix_installed_software_asset_id", table_name="installed_software")
    op.drop_table("installed_software")
    op.drop_table("assets")
    op.drop_table("dependency_scans")
    op.drop_index("ix_intel_snapshots_source", table_name="intel_snapshots")
    op.drop_index("ix_intel_snapshots_cve_id", table_name="intel_snapshots")
    op.drop_table("intel_snapshots")
    op.drop_column("cve_records", "scoring_metadata")
    op.drop_column("cve_records", "patch_now")
    op.drop_column("cve_records", "confidence_score")
    op.drop_column("cve_records", "product")
    op.drop_column("cve_records", "vendor")

