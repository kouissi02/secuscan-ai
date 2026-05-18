"""rename scan result payload to results

Revision ID: 20260518_0002
Revises: 20260518_0001
Create Date: 2026-05-18
"""

from alembic import op
import sqlalchemy as sa


revision = "20260518_0002"
down_revision = "20260518_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    columns = {column["name"] for column in sa.inspect(bind).get_columns("scans")}

    if "result" in columns and "results" not in columns:
        op.alter_column("scans", "result", new_column_name="results")
    elif "result" in columns and "results" in columns:
        bind.execute(sa.text("UPDATE scans SET results = result WHERE results IS NULL"))
        op.drop_column("scans", "result")


def downgrade() -> None:
    bind = op.get_bind()
    columns = {column["name"] for column in sa.inspect(bind).get_columns("scans")}

    if "results" in columns and "result" not in columns:
        op.alter_column("scans", "results", new_column_name="result")
    elif "results" in columns and "result" in columns:
        bind.execute(sa.text("UPDATE scans SET result = results WHERE result IS NULL"))
        op.drop_column("scans", "results")
