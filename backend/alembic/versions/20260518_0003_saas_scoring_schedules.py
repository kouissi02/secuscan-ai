"""add SaaS tenant, scoring, and schedules

Revision ID: 20260518_0003
Revises: 20260518_0002
Create Date: 2026-05-18
"""

from alembic import op
import sqlalchemy as sa


revision = "20260518_0003"
down_revision = "20260518_0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "organizations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("slug", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_organizations")),
    )
    op.create_index(op.f("ix_organizations_slug"), "organizations", ["slug"], unique=True)

    op.add_column("users", sa.Column("role", sa.String(length=32), server_default="owner", nullable=False))
    op.add_column("users", sa.Column("organization_id", sa.String(length=36), nullable=True))
    op.create_index(op.f("ix_users_organization_id"), "users", ["organization_id"], unique=False)
    op.create_foreign_key(op.f("fk_users_organization_id_organizations"), "users", "organizations", ["organization_id"], ["id"], ondelete="SET NULL")

    op.add_column("scans", sa.Column("score", sa.Integer(), nullable=True))
    op.add_column("scans", sa.Column("grade", sa.String(length=4), nullable=True))
    op.add_column("scans", sa.Column("risk_level", sa.String(length=32), nullable=True))
    op.add_column("scans", sa.Column("organization_id", sa.String(length=36), nullable=True))
    op.create_index(op.f("ix_scans_organization_id"), "scans", ["organization_id"], unique=False)
    op.create_foreign_key(op.f("fk_scans_organization_id_organizations"), "scans", "organizations", ["organization_id"], ["id"], ondelete="CASCADE")

    op.create_table(
        "scan_schedules",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("target", sa.String(length=2048), nullable=False),
        sa.Column("frequency", sa.String(length=32), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("owner_id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], name=op.f("fk_scan_schedules_organization_id_organizations"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["owner_id"], ["users.id"], name=op.f("fk_scan_schedules_owner_id_users"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scan_schedules")),
    )
    op.create_index(op.f("ix_scan_schedules_owner_id"), "scan_schedules", ["owner_id"], unique=False)
    op.create_index(op.f("ix_scan_schedules_organization_id"), "scan_schedules", ["organization_id"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_scan_schedules_organization_id"), table_name="scan_schedules")
    op.drop_index(op.f("ix_scan_schedules_owner_id"), table_name="scan_schedules")
    op.drop_table("scan_schedules")
    op.drop_constraint(op.f("fk_scans_organization_id_organizations"), "scans", type_="foreignkey")
    op.drop_index(op.f("ix_scans_organization_id"), table_name="scans")
    op.drop_column("scans", "organization_id")
    op.drop_column("scans", "risk_level")
    op.drop_column("scans", "grade")
    op.drop_column("scans", "score")
    op.drop_constraint(op.f("fk_users_organization_id_organizations"), "users", type_="foreignkey")
    op.drop_index(op.f("ix_users_organization_id"), table_name="users")
    op.drop_column("users", "organization_id")
    op.drop_column("users", "role")
    op.drop_index(op.f("ix_organizations_slug"), table_name="organizations")
    op.drop_table("organizations")
