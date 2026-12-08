"""Offline external domain collection scopes and reports."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = 'f93be41d6720'
down_revision = 'c1f7a4e9b302'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('asset_external_scan_bundle',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('created_by', sa.String(255), nullable=False),
        sa.Column('manifest', JSONB(), nullable=False))
    op.create_table('asset_external_scan_import',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('bundle_id', sa.String(36), sa.ForeignKey('asset_external_scan_bundle.id'), nullable=False),
        sa.Column('run_id', sa.String(36), nullable=False),
        sa.Column('digest', sa.String(64), unique=True, nullable=False),
        sa.Column('imported_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('imported_by', sa.String(255), nullable=False),
        sa.Column('filename', sa.String(150), nullable=False),
        sa.Column('metadata_json', JSONB(), nullable=False),
        sa.UniqueConstraint('bundle_id', 'run_id', name='uq_external_scan_run'))
    op.create_table('asset_external_scan_result',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('import_id', sa.Integer(), sa.ForeignKey('asset_external_scan_import.id', ondelete='CASCADE'), nullable=False),
        sa.Column('domain', sa.String(253), nullable=False),
        sa.Column('target', sa.String(512), nullable=False),
        sa.Column('scanned_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('data', JSONB(), nullable=False),
        sa.UniqueConstraint('import_id', 'target', name='uq_external_scan_target'))
    for key in ('import_id', 'domain', 'scanned_at'):
        op.create_index('ix_asset_external_scan_result_' + key, 'asset_external_scan_result', [key])


def downgrade():
    op.drop_table('asset_external_scan_result')
    op.drop_table('asset_external_scan_import')
    op.drop_table('asset_external_scan_bundle')
