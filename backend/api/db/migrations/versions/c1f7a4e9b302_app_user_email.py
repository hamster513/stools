"""Store an optional verified email for OIDC accounts."""
import sqlalchemy as sa
from alembic import op

revision = "c1f7a4e9b302"
down_revision = "6e8f20a14c37"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("app_user", sa.Column("email", sa.String(254), nullable=True))


def downgrade() -> None:
    op.drop_column("app_user", "email")
