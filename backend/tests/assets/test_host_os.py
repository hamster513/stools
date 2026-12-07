import datetime as dt

import pytest

from api.modules.assets.core.host_os import reported_os
from api.modules.assets.core.matching import Observed
from api.modules.assets.services.assets import apply_observation, pin_field


def observation(source, name, version="", day=1, gone=False):
    seen = dt.datetime(2026, 1, day, tzinfo=dt.UTC)
    return Observed(source=source, source_key=name, os=name, extra={"os_version": version},
                    seen_at=seen, gone_at=seen if gone else None)


def test_source_priority_and_freshness_for_os_only():
    vm = observation("vm", "Debian GNU/Linux", "12")
    ad = observation("ad", "Windows Server 2019", "10.0 (17763)", day=3)
    feed = observation("inventoryfeed", "Astra Linux 1.7", day=4)
    assert reported_os([feed, ad, vm]) == {"source": "vm", "label": "Debian GNU/Linux 12"}
    for incomplete in ("Linux", "GNU/Linux x86_64", "Linux x86-64", "Linux (64-bit)"):
        assert reported_os([observation("vm", incomplete), feed, ad]) == {
            "source": "ad", "label": "Windows Server 2019 · 10.0 (17763)",
        }
    assert reported_os([feed, observation("ad", "Windows"), observation("vm", "Linux 7", gone=True)]) == {
        "source": "inventoryfeed", "label": "Astra Linux 1.7",
    }
    assert reported_os([vm, observation("vm", "Debian GNU/Linux 13", day=2)])["label"] == "Debian GNU/Linux 13"


@pytest.mark.parametrize(("name", "version", "expected"), [
    ("Ubuntu 22.04 LTS", "22.04", "Ubuntu 22.04 LTS"),
    ("CentOS Linux 7.9", "7", "CentOS Linux 7.9"),
    ("Windows 11", "1", "Windows 11 · 1"),
    ("", "10.0.17763", "10.0.17763"),
    ("Linux x86_64", "N/A", None),
    ("Linux", "x86_64", None),
    ("Linux", "Linux x86_64", None),
    ("Ubuntu", "Ubuntu", None),
])
def test_release_text(name, version, expected):
    actual = reported_os([observation("vm", name, version)])
    assert (actual["label"] if actual else None) == expected


def test_other_sources_and_ambiguous_feed_do_not_supply_a_version():
    feed = observation("inventoryfeed", "")
    feed.extra = {"rows": [{"OStype": "Linux", "CIEbuild": "25.1"}]}
    assert reported_os([feed, observation("ksc", "Ubuntu 22.04"), observation("ad", "Windows x64")]) is None


def test_detail_preserves_pinned_name_and_reads_existing_ad_and_feed(auth_client, db_session):
    def add(source, name, version=""):
        row = observation(source, name, version)
        row.name, row.fqdn = "os-example", "os-example.example.test"
        row.source_key = row.fqdn
        asset, _ = apply_observation(db_session, row)
        db_session.commit()
        return asset.id

    host_id = add("vm", "Linux")
    pin_field(db_session, host_id, "os", True)
    endpoint = f"/api/assets/assets/{host_id}"
    assert auth_client.get(endpoint).json()["reported_os"] is None
    assert add("inventoryfeed", "Debian 12") == host_id
    assert auth_client.get(endpoint).json()["reported_os"] == {"source": "inventoryfeed", "label": "Debian 12"}
    assert add("ad", "Debian", "12.5") == host_id
    card = auth_client.get(endpoint).json()
    assert card["os"] == "Linux" and card["pinned"]["os"]
    assert card["reported_os"] == {"source": "ad", "label": "Debian 12.5"}
