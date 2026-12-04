"""Synthetic workbooks only: bounded parsing, partial import and manual data priority."""
import datetime as dt
import io
import zipfile

import pytest
from openpyxl import Workbook
from sqlalchemy import func, select

from api.jobs import JobCancelled
from api.limits import MB, limit_for
from api.modules.assets.core import inventory_xlsx as core
from api.modules.assets.core.matching import Observed
from api.modules.assets.models import (
    Asset,
    AssetObservation,
    AssetUser,
    AssetUserObservation,
    Network,
)
from api.modules.assets.services import inventory_xlsx as svc
from api.modules.assets.services.assets import (
    apply_observation,
    bulk_update,
    merge_assets,
    update_manual,
)

BASE = '/api/assets/inventory-xlsx'


def workbook(rows, headers=None):
    headers = headers or list(dict.fromkeys(key for row in rows for key in row))
    book = Workbook()
    sheet = book.active
    sheet.append(headers)
    for row in rows:
        sheet.append([row.get(key) for key in headers])
    data = io.BytesIO()
    book.save(data)
    return data.getvalue()


def inspect(client, data, **params):
    response = client.post(BASE + '/preview', files={'file': ('inventory.xlsx', data)}, params=params)
    assert response.status_code == 200, response.text
    return response.json()


def run(client, data, filename='inventory.xlsx'):
    preview = inspect(client, data)
    response = client.post(BASE + '/import', files={'file': (filename, data)}, data={'digest': preview['digest']})
    assert response.status_code == 202, response.text
    result = client.get(f"/api/assets/jobs/{response.json()['job_id']}")
    assert result.status_code == 200, result.text
    return result.json()


def asset(db, key, *, source='vm', **values):
    item, _ = apply_observation(db, Observed(source=source, source_key=key, **values))
    db.commit()
    return item.id


@pytest.mark.parametrize('status,expected', [('On',1), (' on ',1), ('ON',1), ('Off',0), ('Unknown',0), ('',0), ('yes',0)])
def test_create_only_on_and_preview_read_only(assets_admin, db_session, status, expected):
    data = workbook([{'Host name':'srv-one', 'Status':status, 'Primary role':'Spare'}])
    before = inspect(assets_admin, data)
    assert before['counts'].get('new',0) == expected
    assert db_session.scalar(select(func.count()).select_from(Asset)) == 0
    assert run(assets_admin, data)['status'] == 'done'
    db_session.expire_all()
    assert db_session.scalar(select(func.count()).select_from(Asset)) == expected


def test_enrichment_repeat_merge_blank_cells_sql_and_manual_priority(assets_admin, db_session):
    existing = asset(db_session, 'vm-1', name='srv-one', fqdn='srv-one.example.test', domain='example.test',
                     ip='10.1.1.1', ips=['10.1.1.1','10.2.1.1'], os='Windows Server 2016')
    row = {'Host name':'srv-one.example.test', 'Status':'Off', 'CIE build':'B1', 'Criticality':'High',
           'OS type':'Win Srv 2016', 'IPs':'10.1.1.1; 10.2.1.1', 'Location':'DC 1', 'Zone':'DMZ',
           'Description':'description', 'Infrastructure group':'G1', 'Primary role':'PROD', 'HW Type':'Virtual',
           'ESX cluster name':'cluster 1', 'Owner group':'owners'}
    data = workbook([row])
    assert run(assets_admin, data)['status'] == 'done'
    assert run(assets_admin, data, 'renamed.xlsx')['status'] == 'done'
    db_session.expire_all()
    assert db_session.scalar(select(func.count()).select_from(AssetObservation).where(AssetObservation.source == 'inventoryfeed')) == 1
    saved = db_session.get(Asset, existing)
    assert saved.criticality == 'High' and saved.criticality_source == svc.SOURCE
    detail = assets_admin.get(f'/api/assets/assets/{existing}').json()
    extra = next(o['extra'] for o in detail['observations'] if o['source'] == 'inventoryfeed')
    assert extra['fields']['Location'] == 'DC 1' and extra['os_comparison']['status'] == 'matches'
    assert saved.os == 'Windows Server 2016'
    apply_observation(db_session, Observed(source='inventoryfeed',source_key='1:srv-one.example.test',name='srv-one',fqdn='srv-one.example.test',domain='example.test',extra={'rows':[{'HostName':'srv-one'}]}))
    update_manual(db_session, existing, {'criticality':'Critical'})
    db_session.commit()
    assert run(assets_admin, workbook([{'Host name':row['Host name'], 'Status':'Unknown','Location':'','Criticality':'Low'}]))['status'] == 'done'
    db_session.expire_all()
    assert db_session.get(Asset,existing).criticality == 'Critical'
    obs = db_session.scalar(select(AssetObservation).where(AssetObservation.source_key=='xlsx:srv-one.example.test'))
    assert obs.extra['fields']['Location']=='DC 1' and len(obs.ips)==2
    assert db_session.scalar(select(AssetObservation).where(AssetObservation.source_key=='1:srv-one.example.test')).gone_at is None
    target = asset(db_session, 'ad-2', source='ad', name='domain-name', fqdn='domain-name.example.test',domain='example.test')
    merge_assets(db_session, target, existing, "test")
    db_session.commit()
    assert run(assets_admin, data)['status']=='done'
    db_session.expire_all()
    assert db_session.scalar(select(AssetObservation).where(AssetObservation.source_key=='xlsx:srv-one.example.test')).asset_id==target
    assert db_session.scalar(select(func.count()).select_from(Asset).where(Asset.merged_into.is_(None)))==1
    assert db_session.get(Asset,target).criticality=='Critical'


@pytest.mark.parametrize('bulk',[False,True])
def test_manual_clearing_does_not_get_refilled(assets_admin, db_session, bulk):
    ident=asset(db_session,'vm-1',name='srv-one')
    if bulk:
        bulk_update(db_session,[ident],criticality='')
    else:
        update_manual(db_session,ident,{'criticality':''})
    db_session.commit()
    assert run(assets_admin,workbook([{'Host name':'srv-one','Status':'On','Criticality':'Critical'}]))['status']=='done'
    db_session.expire_all()
    assert db_session.get(Asset,ident).criticality==''
    assert db_session.get(Asset,ident).criticality_source=='manual'


def test_ambiguity_and_conflicting_aliases_never_create(assets_admin, db_session):
    asset(db_session,'vm-1',name='shared',fqdn='shared.one.test',domain='one.test')
    asset(db_session,'vm-2',name='shared',fqdn='shared.two.test',domain='two.test')
    data=workbook([{'Host name':'shared','Status':'on'}, {'Host name':'shared.one.test','Name':'shared.two.test','Status':'on'}])
    result=inspect(assets_admin,data)
    assert result['counts']=={'ambiguous':2}
    assert run(assets_admin,data)['status']=='done'
    assert db_session.scalar(select(func.count()).select_from(Asset))==2


def test_alias_name_matches_and_non_on_updates(assets_admin, db_session):
    ident=asset(db_session,'vm-1',name='srv-one')
    data=workbook([{'Host name':'inventory-one','Name':'srv-one','Status':'off','CIE build':'new'}])
    assert inspect(assets_admin,data)['rows'][0]['asset_id']==ident
    assert run(assets_admin,data)['status']=='done'
    db_session.expire_all()
    assert db_session.scalar(select(AssetObservation).where(AssetObservation.source_key=='xlsx:inventory-one')).asset_id==ident
    assert db_session.scalar(select(func.count()).select_from(Asset))==1


def test_owners_exact_ad_only_ambiguity_and_metadata(assets_admin,db_session):
    at=dt.datetime.now(dt.UTC)
    for sid, display, source in [('1','Alice Smith','ad'),('2','Bob Jones','ad'),('3','Bob Jones','ad'),('4','KSC Only','ksc')]:
        user=AssetUser(sid=sid,name_key='example.test\\u'+sid,sam='u'+sid,display_name=display,local=False)
        db_session.add(user);db_session.flush()
        db_session.add(AssetUserObservation(user_id=user.id,source=source,source_key=sid,seen_at=at,data={'mail':'user'+sid+'@example.test'}))
    db_session.commit()
    data=workbook([{'Host name':'srv-one','Status':'on','Primary owner':'Smith, Alice','Secondary owner':'Jones, Bob'},
                   {'Host name':'srv-two','Status':'on','Primary owner':'KSC Only','Secondary owner':'user1@example.test'}])
    view=inspect(assets_admin,data)
    assert view['owner_counts']=={'matched':2,'ambiguous':1,'unmatched':1}
    assert run(assets_admin,data)['status']=='done'
    db_session.expire_all()
    obs=db_session.scalar(select(AssetObservation).where(AssetObservation.source_key=='xlsx:srv-one'))
    assert obs.extra['owners']['Primary owner']['user_id'] is not None
    assert obs.extra['owners']['Secondary owner']['user_id'] is None


def test_networks_not_rewritten_and_partial_files_do_not_mark_gone(assets_admin,db_session):
    network=Network(cidr='10.1.1.0/24',title='existing',site='Original site')
    db_session.add(network);db_session.commit()
    first=workbook([{'Host name':'srv-one','Status':'on','IPs':'10.1.1.1','Location':'Other','Zone':'DMZ'}])
    assert run(assets_admin,first)['status']=='done'
    assert run(assets_admin,workbook([{'Host name':'srv-two','Status':'on'}]))['status']=='done'
    db_session.expire_all()
    assert db_session.get(Network,network.id).site=='Original site'
    assert db_session.scalar(select(AssetObservation).where(AssetObservation.source_key=='xlsx:srv-one')).gone_at is None


def test_parser_preserves_types_reordered_headers_duplicates_and_errors():
    row={'Status':'On','Host name':'srv-one','Criticality':'N/A','Modified':dt.datetime(2026,1,1)}  # noqa: DTZ001 — Excel dates are timezone-naive
    parsed=core.parse(workbook([row,row]))
    assert parsed.rows[0].values['Modified']=='2026-01-01T00:00:00'
    assert parsed.rows[1].duplicate
    conflicting=core.parse(workbook([row,{**row,'Status':'Off'}]))
    assert all(r.error for r in conflicting.rows)
    formula=core.parse(workbook([{'Host name':'srv-one','Status':'on','Description':'=1+1'}]))
    assert formula.rows[0].error
    badip=core.parse(workbook([{'Host name':'srv-one','Status':'on','IPs':'invalid'}]))
    assert badip.rows[0].error
    assert core.criticality('N/A')==''


def test_parser_limits_and_invalid_files(monkeypatch):
    for data in (b'',b'not xlsx',workbook([{'Name':'srv-one','Status':'on'}])):
        with pytest.raises(core.InventoryError):core.parse(data)
    huge=io.BytesIO()
    with zipfile.ZipFile(huge,'w',zipfile.ZIP_DEFLATED) as z:z.writestr('big.xml','x'*2048)
    monkeypatch.setattr(core,'MAX_EXPANDED',1024)
    with pytest.raises(core.InventoryError,match='распакованного'):core.parse(huge.getvalue())
    monkeypatch.setattr(core,'MAX_EXPANDED',80*1024*1024)
    monkeypatch.setattr(core,'MAX_ROWS',1)
    with pytest.raises(core.InventoryError):core.parse(workbook([{'Host name':'a','Status':'on'},{'Host name':'b','Status':'on'}]))


@pytest.mark.parametrize('cancel',[False,True])
def test_atomic_failure_or_cancel_rolls_back(assets_admin,db_session,monkeypatch,cancel):
    original=svc.apply_observation
    calls=0
    def fail(*args,**kwargs):
        nonlocal calls
        calls+=1
        if calls==2:
            if cancel:raise JobCancelled()
            raise ValueError('synthetic failure')
        return original(*args,**kwargs)
    monkeypatch.setattr(svc,'apply_observation',fail)
    result=run(assets_admin,workbook([{'Host name':'srv-one','Status':'on'},{'Host name':'srv-two','Status':'on'}]))
    assert result['status']==('cancelled' if cancel else 'failed')
    db_session.expire_all()
    assert db_session.scalar(select(func.count()).select_from(Asset))==0
    assert db_session.scalar(select(func.count()).select_from(AssetObservation))==0


def test_permissions_digest_and_paging(client_as,db_session):
    writer,reader=client_as({'assets':'write'}),client_as({'assets':'read'})
    data=workbook([{'Host name':'srv-'+str(i),'Status':'on'} for i in range(101)])
    assert reader.post(BASE+'/preview',files={'file':('a.xlsx',data)}).status_code==403
    assert reader.post(BASE+'/import',files={'file':('a.xlsx',data)},data={'digest':'0'*64}).status_code==403
    view=inspect(writer,data,offset=100,state='new')
    assert view['filtered']==101 and len(view['rows'])==1
    assert writer.post(BASE+'/import',files={'file':('a.xlsx',data)},data={'digest':'0'*64}).status_code==409
    assert writer.post(BASE+'/preview',files={'file':('a.csv',data)}).status_code==422
    assert db_session.scalar(select(func.count()).select_from(Asset))==0
    assert limit_for('POST',BASE+'/preview')==11*MB
    assert limit_for('POST',BASE+'/import')==11*MB


@pytest.mark.parametrize('left,right,expected', [('Win Srv 2016','Microsoft Windows Server 2016','matches'),
    ('Windows Server 2016','Windows','unknown'),('Linux','','unknown'),('red os','red os','matches'),
    ('Windows Server 2016','Windows Server 2022','different')])
def test_os_comparison(left,right,expected):
    assert core.os_comparison(left,right)['status']==expected


@pytest.mark.parametrize('encoding', ['utf-8', 'utf-16'])
def test_xml_entities_rejected_before_openpyxl(encoding):
    data=io.BytesIO()
    payload='<?xml version="1.0" encoding="'+encoding+'"?><!DOCTYPE root [<!ENTITY x "hello">]><root>&x;</root>'
    with zipfile.ZipFile(data,'w') as archive:
        archive.writestr('metadata.xml',payload.encode(encoding))
    with pytest.raises(core.InventoryError,match='XML-сущностей'):
        core.parse(data.getvalue())


def test_manual_empty_priority_survives_merge(db_session):
    one=asset(db_session,'vm-1',name='one')
    two=asset(db_session,'vm-2',name='two')
    update_manual(db_session,one,{'criticality':''})
    update_manual(db_session,two,{'criticality':'Critical'})
    merge_assets(db_session,one,two,'test')
    db_session.commit()
    assert db_session.get(Asset,one).criticality==''
    assert db_session.get(Asset,one).criticality_source=='manual'


@pytest.mark.parametrize('bad_digest', ['é'*64, 'X'*64])
def test_invalid_digest_is_validation_error(assets_admin,bad_digest):
    data=workbook([{'Host name':'one','Status':'on'}])
    response=assets_admin.post(BASE+'/import',files={'file':('a.xlsx',data)},data={'digest':bad_digest})
    assert response.status_code==422


def test_long_header_rejected():
    with pytest.raises(core.InventoryError,match='Заголовки'):
        core.parse(workbook([{'Host name':'one','Status':'on','x'*256:'value'}]))


@pytest.mark.parametrize('manual', ['Critical', ''])
def test_merge_keeps_manual_over_xlsx_criticality(db_session,manual):
    one=asset(db_session,'vm-1',name='one')
    two=asset(db_session,'vm-2',name='two')
    first=db_session.get(Asset,one)
    first.criticality,first.criticality_source='High',svc.SOURCE
    update_manual(db_session,two,{'criticality':manual})
    merge_assets(db_session,one,two,'test')
    db_session.commit()
    assert db_session.get(Asset,one).criticality==manual
    assert db_session.get(Asset,one).criticality_source=='manual'
