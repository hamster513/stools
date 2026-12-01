"""Recent saved NetTrace flows for the same publication, snapshot, port and ingress."""
import json
from collections import defaultdict
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from api.modules.radar.models import NettraceDevice, NettraceSnapshot
from api.modules.radar.paths import port_ranges, public_source, publication_interfaces


def latest_checks(db: Session, snap: NettraceSnapshot, items: list[dict[str, Any]]) -> None:
    if not items:
        return
    by_address: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for item in items:
        address = item['publication'].get('external')
        if isinstance(address, str):
            by_address[(item['device_id'], address)].append(item)
    # One bounded lookup per distinct firewall/address on this page. Read flow summaries only.
    pairs = [{'device': key[0], 'address': key[1]} for key in by_address]
    results = db.execute(text("""SELECT pair.device,pair.address,ev.* FROM
        jsonb_to_recordset(CAST(:pairs AS jsonb)) AS pair(device text,address text)
        CROSS JOIN LATERAL (SELECT e.id,e.request,e.verdict,e.finished_at FROM radar_nettrace_evaluation e
          WHERE e.generation=:generation AND e.snapshot_set_id=:sid AND e.finished_at IS NOT NULL
            AND e.request->'source'->>'entry_device_id'=pair.device AND e.request->'destination'->>'address'=pair.address
          ORDER BY e.id DESC LIMIT 50) ev ORDER BY ev.id DESC"""),
        {'pairs': json.dumps(pairs), 'generation': snap.generation, 'sid': snap.snapshot_set_id}).mappings()
    device_ids = {item['device_row_id'] for item in items}
    interfaces = dict(db.execute(select(NettraceDevice.id, NettraceDevice.document['interfaces'])
                      .where(NettraceDevice.id.in_(device_ids)).limit(len(device_ids))).all())
    for row in results:
        flow = row['request']
        if not public_source(flow['source']['address']):
            continue
        for item in by_address[(row['device'], row['address'])]:
            pub = item['publication']
            if 'latest_check' in item or pub.get('protocol') not in ('any', flow['protocol']):
                continue
            zone = publication_interfaces(pub, interfaces.get(item['device_row_id']) or []).get(flow['source'].get('entry_interface'))
            if zone and any(lo <= flow['destination']['port'] <= hi for lo, hi in port_ranges(pub.get('ports')) or []):
                item['latest_check'] = {'id': row['id'], 'request': flow, 'verdict': row['verdict'],
                                        'finished_at': row['finished_at'], 'zone': zone}
