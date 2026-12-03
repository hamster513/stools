"""Merge the independent scheduler revision with the deployed Assets migrations.

Existing stands at this revision already have both schemas. New installations
apply each parent migration before reaching this point.
"""

revision = "f426c105ea37"
down_revision = ("e315b9f4d026", "c44b7a39d102")
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
