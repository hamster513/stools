"""Keep OS name and version for all hosts covered by a MaxPatrol export."""
import sqlalchemy as sa
from alembic import op

revision = "6e8f20a14c37"
down_revision = "0ce618bed250"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("vm_host_cve_coverage", sa.Column("os_name", sa.Text(), nullable=False, server_default=""))
    op.add_column("vm_host_cve_coverage", sa.Column("os_version", sa.Text(), nullable=False, server_default=""))


def downgrade() -> None:
    op.drop_column("vm_host_cve_coverage", "os_version")
    op.drop_column("vm_host_cve_coverage", "os_name")
