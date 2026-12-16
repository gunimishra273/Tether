from __future__ import annotations

from tether.contract.amend import amend
from tether.contract.store import ContractStore
from tether.contract.templates import TEMPLATES
from tether.db import Database
from tether.models import Permission


def test_store_current_is_highest_approved(db: Database) -> None:
    store = ContractStore(db)
    first = TEMPLATES["docs-only"]
    second = amend(first, Permission(kind="write", value="docs/releases/**"))
    store.save("ses_one", first, approved_by="admin", status="approved")
    store.save("ses_one", second, approved_by=None, status="proposed")
    assert store.current("ses_one") == first
    assert store.get("ses_one", 2) == second
    assert store.versions("ses_one") == [first]

    approved_second = second.model_copy()
    store.save("ses_two", approved_second, approved_by="admin", status="approved")
    assert store.current("ses_two") == second
