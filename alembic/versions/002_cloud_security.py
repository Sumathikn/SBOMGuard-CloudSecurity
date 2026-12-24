"""add cloud security tables (cloud_scans and cloud_findings)

Revision ID: 002_cloud_security
Revises: 001_initial_schema
Create Date: 2026-12-24 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "002_cloud_security"
down_revision: Union[str, None] = "001_initial_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "cloud_scans",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("project_id", sa.String(length=64), nullable=True),
        sa.Column("scan_domain", sa.String(length=32), nullable=False),
        sa.Column("target", sa.String(length=512), nullable=False),
        sa.Column("scanner_tool", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("critical_count", sa.Integer(), nullable=False),
        sa.Column("high_count", sa.Integer(), nullable=False),
        sa.Column("medium_count", sa.Integer(), nullable=False),
        sa.Column("low_count", sa.Integer(), nullable=False),
        sa.Column("total_findings", sa.Integer(), nullable=False),
        sa.Column("syft_sbom_json", sa.JSON(), nullable=True),
        sa.Column("raw_metadata", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_cloud_scans_project_id", "cloud_scans", ["project_id"])
    op.create_index("ix_cloud_scans_scan_domain", "cloud_scans", ["scan_domain"])
    op.create_index("ix_cloud_scans_created_at", "cloud_scans", ["created_at"])

    op.create_table(
        "cloud_findings",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("cloud_scan_id", sa.String(length=64), nullable=False),
        sa.Column("rule_id", sa.String(length=128), nullable=False),
        sa.Column("finding_type", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("resource", sa.String(length=256), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("remediation", sa.Text(), nullable=True),
        sa.Column("file_path", sa.String(length=512), nullable=True),
        sa.Column("installed_version", sa.String(length=128), nullable=True),
        sa.Column("fixed_version", sa.String(length=128), nullable=True),
        sa.ForeignKeyConstraint(["cloud_scan_id"], ["cloud_scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_cloud_findings_cloud_scan_id", "cloud_findings", ["cloud_scan_id"])
    op.create_index("ix_cloud_findings_rule_id", "cloud_findings", ["rule_id"])
    op.create_index("ix_cloud_findings_severity", "cloud_findings", ["severity"])
    op.create_index("ix_cloud_findings_scan_sev", "cloud_findings", ["cloud_scan_id", "severity"])


def downgrade() -> None:
    op.drop_table("cloud_findings")
    op.drop_table("cloud_scans")
