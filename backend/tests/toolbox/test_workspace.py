import pytest
from fastapi import HTTPException

from api.modules.toolbox.routers.workspace import Analysis, approved_context, validate_xml
from api.rbac import needed


def test_schema_boundary():
    xsd = '<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="x" type="xs:int"/></xs:schema>'
    assert not validate_xml('<x>42</x>', xsd)
    assert validate_xml('<x>no</x>', xsd)[0]['Строка'] == '1'
    for bad in ['<!DOCTYPE x><x/>', '<unclosed>']:
        with pytest.raises(HTTPException):
            validate_xml(bad, xsd)
    with pytest.raises(HTTPException):
        validate_xml('<x/>', xsd.replace('<xs:element', '<xs:include schemaLocation="file:///test"/><xs:element'))


def test_disclosure():
    assert needed('POST','/api/toolbox/xsd') == ('toolbox','read')
    assert needed('POST','/api/toolbox/explain') == ('toolbox','write')
    assert approved_context(Analysis(mode='public', text='CVE-2025-1234\nT1003', confirmed=True))
    for raw in ['example.invalid', 'CVE-2025-1234\nprivate', 'T1234: private']:
        with pytest.raises(HTTPException):
            approved_context(Analysis(mode='public', text=raw, confirmed=True))
    with pytest.raises(HTTPException):
        approved_context(Analysis(mode='public', text='T1234'))
    assert approved_context(Analysis(mode='internal', text='source'))



def test_package_query_requires_both_sources(auth_client):
    response = auth_client.post('/api/toolbox/packages', json={
        'packages': [{'name': 'demo-package', 'version': '2.0', 'os': 'Example'}]})
    assert response.status_code == 200
    assert 'Нет совпадений' in response.json()[0]['Статус']
