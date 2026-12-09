import datetime as dt
import pytest
from api.modules.assets.core.lifecycle_identity import identify, release_aliases
from api.modules.vm.core.rhel_lifecycle import enrich_rhel


def table(headers, rows):
    return '<table>' + ''.join('<tr>' + ''.join('<td>' + c + '</td>' for c in row) + '</tr>' for row in [headers, *rows]) + '</table>'


def documents():
    dates = table(['Release', 'General Availability Date'], [
        ['RHEL 8.10', '2024-05-22'], ['RHEL 8.9', '2023-11-14'], ['RHEL 8.8', '2023-05-16'],
        ['RHEL 9.6', '2025-05-20'], ['RHEL 9.5', '2024-11-12'], ['RHEL 9.4', '2024-04-30'],
    ])
    legacy = ''.join('<h3>' + name + '</h3>' + table(['Release', 'End Date', 'Status'], rows) for name, rows in [
        ('Active and Retired EUS Streams', [['RHEL 8.8', 'May 31, 2025', 'Retired'], ['RHEL 9.4', 'April 30, 2026', 'Active']]),
        ('Active and Planned Enhanced EUS Streams', [['RHEL 9.4', 'April 30, 2028', 'Active'], ['RHEL 10.8', 'Planned', 'Planned']]),
        ('Active and Planned E4S Streams', [['RHEL 8.8', 'May 31, 2027', 'Active']]),
    ])
    return dates.encode(), legacy.encode()


def majors():
    return [dict(product='rhel', cycle=c, standard_until=s, extended_until=e, extension='entitlement',
                 state='unknown', source_url='https://access.redhat.com/support/policy/updates/errata')
            for c,s,e in [('8','2029-05-31','2033-05-31'),('9','2032-05-31','2036-05-31')]]


def test_rhel_identity_keeps_minor_and_never_guesses_it():
    assert identify('rhel 8 · 8.10') == ('rhel', '8.10')
    assert identify('rhel 8.10') == ('rhel', '8.10')
    assert identify('Red Hat Enterprise Linux release 8.8 (Ootpa)') == ('rhel', '8.8')
    assert identify('rhel 8.8 · 8.10') == ('', '')
    assert '8' not in release_aliases('rhel', [('8',None),('8.8',None),('8.10',None)])


def test_rhel_minor_calendar_and_programs_are_distinct():
    rows = {r['cycle']: r for r in enrich_rhel(majors(), *documents(), dt.date(2025,6,1))}
    assert rows['8.10']['standard_until'] == '2029-05-31'
    assert rows['8.8']['standard_until'] == '2023-11-13'
    assert rows['8.8']['support_options']['eus']['until'] == '2025-05-31'
    assert rows['8.8']['support_options']['e4s']['until'] == '2027-05-31'
    assert rows['9.4']['support_options']['enhanced_eus']['until'] == '2028-04-30'
    assert rows['9.6']['state'] == 'supported' and rows['9.6']['standard_until'] is None
    assert '10.8' not in rows  # planned is not a release


def test_changed_vendor_structure_fails_closed():
    dates, legacy = documents()
    with pytest.raises(ValueError):
        enrich_rhel(majors(), dates.replace(b'General Availability Date', b'Other date'), legacy, dt.date(2025,6,1))
    with pytest.raises(ValueError):
        enrich_rhel(majors(), dates, legacy.replace(b'End Date', b'Random date'), dt.date(2025,6,1))


def test_elcp_and_long_life_require_separate_confirmation():
    policy = b'6 years of support from general availability; 9 years of support; beginning with RHEL 9.2; renewable annual'
    rows = {r['cycle']: r for r in enrich_rhel(majors(), *documents(), dt.date(2025,6,1),policy_raw=policy)}
    assert rows['8.10']['support_options']['elcp']['until']=='2033-05-31'
    assert rows['9.4']['support_options']['elcp']['until']=='2030-04-29'
    assert rows['9.4']['support_options']['ll']['until'] is None
    assert rows['9.4']['extended_until'] is None  # vendor has no unconditional LL end date


def test_archive_rejects_untrusted_program_fields():
    from api.modules.vm.core import os_lifecycle_archive as a
    rows=enrich_rhel(majors(), *documents(), dt.date(2025,6,1))
    source=dict(id='rhel',source_url=a.SOURCES['rhel'],records=rows,error=None)
    a._validate_source(source)
    target=next(r for r in rows if r['cycle']=='8.8')
    target['support_options']['eus']['source_url']='https://untrusted.example/policy'
    with pytest.raises(ValueError): a._validate_source(source)


def test_missing_historical_minor_does_not_borrow_later_release_date():
    dates,legacy=documents()
    dates=dates.replace(b'<tr><td>RHEL 8.9</td><td>2023-11-14</td></tr>',b'')
    rows={r['cycle']:r for r in enrich_rhel(majors(),dates,legacy,dt.date(2025,6,1))}
    assert rows['8.8']['standard_until'] is None and rows['8.8']['state']=='unknown'
    assert rows['8.10']['standard_until']=='2029-05-31'


def test_vendor_planned_groups_and_final_e4s_annotations():
    dates,legacy=documents()
    legacy=legacy.replace(b'RHEL 10.8',b'RHEL 10.4, 10.6, 10.8')
    legacy=legacy.replace(b'May 31, 2027</td><td>Active',b'May 31, 2027</td><td>Active (last RHEL 8 E4S stream)')
    rows={r['cycle']:r for r in enrich_rhel(majors(),dates,legacy,dt.date(2025,6,1))}
    assert rows['8.8']['support_options']['e4s']['until']=='2027-05-31'
