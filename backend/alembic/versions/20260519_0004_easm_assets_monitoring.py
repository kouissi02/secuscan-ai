"""add EASM assets and monitoring

Revision ID: 20260519_0004
Revises: 20260518_0003
Create Date: 2026-05-19
"""

from alembic import op
import sqlalchemy as sa


revision = "20260519_0004"
down_revision = "20260518_0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "subdomains",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column("ip_addresses", sa.JSON(), nullable=True),
        sa.Column("status_code", sa.Integer(), nullable=True),
        sa.Column("title", sa.String(length=255), nullable=True),
        sa.Column("technologies", sa.JSON(), nullable=True),
        sa.Column("cloud_provider", sa.String(length=64), nullable=True),
        sa.Column("has_admin_panel", sa.Boolean(), nullable=False),
        sa.Column("risk_level", sa.String(length=32), nullable=True),
        sa.Column("risk_score", sa.Integer(), nullable=True),
        sa.Column("screenshot", sa.Text(), nullable=True),
        sa.Column("metadata_json", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], name=op.f("fk_subdomains_scan_id_scans"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_subdomains")),
        sa.UniqueConstraint("scan_id", "hostname", name="uq_subdomains_scan_hostname"),
    )
    op.create_index(op.f("ix_subdomains_scan_id"), "subdomains", ["scan_id"], unique=False)
    op.create_index(op.f("ix_subdomains_hostname"), "subdomains", ["hostname"], unique=False)

    op.create_table(
        "assets",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("asset_type", sa.String(length=64), nullable=False),
        sa.Column("value", sa.String(length=2048), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], name=op.f("fk_assets_scan_id_scans"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_assets")),
        sa.UniqueConstraint("scan_id", "asset_type", "value", name="uq_assets_scan_type_value"),
    )
    op.create_index(op.f("ix_assets_scan_id"), "assets", ["scan_id"], unique=False)
    op.create_index(op.f("ix_assets_asset_type"), "assets", ["asset_type"], unique=False)

    op.create_table(
        "asset_relations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("source_id", sa.String(length=36), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=False),
        sa.Column("relation_type", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], name=op.f("fk_asset_relations_scan_id_scans"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["source_id"], ["assets.id"], name=op.f("fk_asset_relations_source_id_assets"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_id"], ["assets.id"], name=op.f("fk_asset_relations_target_id_assets"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_asset_relations")),
        sa.UniqueConstraint("scan_id", "source_id", "target_id", "relation_type", name="uq_asset_relations_edge"),
    )
    op.create_index(op.f("ix_asset_relations_scan_id"), "asset_relations", ["scan_id"], unique=False)
    op.create_index(op.f("ix_asset_relations_source_id"), "asset_relations", ["source_id"], unique=False)
    op.create_index(op.f("ix_asset_relations_target_id"), "asset_relations", ["target_id"], unique=False)

    op.create_table(
        "monitoring_schedules",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("frequency", sa.String(length=32), nullable=False),
        sa.Column("webhook_url", sa.String(length=2048), nullable=True),
        sa.Column("slack_webhook_url", sa.String(length=2048), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("owner_id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], name=op.f("fk_monitoring_schedules_scan_id_scans"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["owner_id"], ["users.id"], name=op.f("fk_monitoring_schedules_owner_id_users"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], name=op.f("fk_monitoring_schedules_organization_id_organizations"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_monitoring_schedules")),
    )
    op.create_index(op.f("ix_monitoring_schedules_scan_id"), "monitoring_schedules", ["scan_id"], unique=False)
    op.create_index(op.f("ix_monitoring_schedules_owner_id"), "monitoring_schedules", ["owner_id"], unique=False)
    op.create_index(op.f("ix_monitoring_schedules_organization_id"), "monitoring_schedules", ["organization_id"], unique=False)

    op.create_table(
        "scan_history",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("score", sa.Integer(), nullable=True),
        sa.Column("grade", sa.String(length=4), nullable=True),
        sa.Column("risk_level", sa.String(length=32), nullable=True),
        sa.Column("asset_count", sa.Integer(), nullable=False),
        sa.Column("finding_count", sa.Integer(), nullable=False),
        sa.Column("diff", sa.JSON(), nullable=True),
        sa.Column("snapshot", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], name=op.f("fk_scan_history_scan_id_scans"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scan_history")),
    )
    op.create_index(op.f("ix_scan_history_scan_id"), "scan_history", ["scan_id"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_scan_history_scan_id"), table_name="scan_history")
    op.drop_table("scan_history")
    op.drop_index(op.f("ix_monitoring_schedules_organization_id"), table_name="monitoring_schedules")
    op.drop_index(op.f("ix_monitoring_schedules_owner_id"), table_name="monitoring_schedules")
    op.drop_index(op.f("ix_monitoring_schedules_scan_id"), table_name="monitoring_schedules")
    op.drop_table("monitoring_schedules")
    op.drop_index(op.f("ix_asset_relations_target_id"), table_name="asset_relations")
    op.drop_index(op.f("ix_asset_relations_source_id"), table_name="asset_relations")
    op.drop_index(op.f("ix_asset_relations_scan_id"), table_name="asset_relations")
    op.drop_table("asset_relations")
    op.drop_index(op.f("ix_assets_asset_type"), table_name="assets")
    op.drop_index(op.f("ix_assets_scan_id"), table_name="assets")
    op.drop_table("assets")
    op.drop_index(op.f("ix_subdomains_hostname"), table_name="subdomains")
    op.drop_index(op.f("ix_subdomains_scan_id"), table_name="subdomains")
    op.drop_table("subdomains")
