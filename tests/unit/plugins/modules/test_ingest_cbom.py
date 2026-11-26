# GNU General Public License v3.0+

"""Unit tests for ingest_cbom."""

from __future__ import absolute_import, division, print_function
__metaclass__ = type

import json
import os

import pytest
from unittest.mock import patch

from ansible.module_utils import basic
from ansible.module_utils.common.text.converters import to_bytes


def set_module_args(args):
    """Prepare module args for AnsibleModule instantiation."""
    args = json.dumps({'ANSIBLE_MODULE_ARGS': args})
    basic._ANSIBLE_ARGS = to_bytes(args)
    if hasattr(basic, '_ANSIBLE_PROFILE'):
        # Ansible 2.19+ rejects the historical 'json' profile name.
        basic._ANSIBLE_PROFILE = 'legacy'


class AnsibleExitJson(Exception):
    pass


class AnsibleFailJson(Exception):
    pass


def exit_json(*args, **kwargs):
    if 'changed' not in kwargs:
        kwargs['changed'] = False
    raise AnsibleExitJson(kwargs)


def fail_json(*args, **kwargs):
    kwargs['failed'] = True
    raise AnsibleFailJson(kwargs)


@pytest.fixture(autouse=True)
def patch_module():
    with patch.object(basic.AnsibleModule, 'exit_json', exit_json):
        with patch.object(basic.AnsibleModule, 'fail_json', fail_json):
            yield


def _run_module(args):
    import importlib
    module_path = os.path.join(
        os.path.dirname(__file__), '..', '..', '..', '..',
        'plugins', 'modules', 'ingest_cbom.py',
    )
    spec = importlib.util.spec_from_file_location('ingest_cbom', module_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    set_module_args(args)
    try:
        mod.main()
    except AnsibleExitJson as exc:
        return exc.args[0]
    except AnsibleFailJson as exc:
        return exc.args[0]


# CycloneDX 1.6 CBOM: classical TLS protocol behind nginx, OpenSSL 3.0.9,
# an RSA certificate, RHEL 9 without pqrpm.
CBOM_1_6 = {
    'bomFormat': 'CycloneDX',
    'specVersion': '1.6',
    'metadata': {'component': {'name': 'rhel-9.7-web'}},
    'components': [
        {
            'type': 'cryptographic-asset',
            'bom-ref': 'protocol/tls-1.2',
            'name': 'TLS 1.2',
            'cryptoProperties': {
                'assetType': 'protocol',
                'protocolProperties': {'type': 'tls'},
            },
            'properties': [{'name': 'listener', 'value': 'nginx'}],
        },
        {
            'type': 'library',
            'bom-ref': 'library/openssl',
            'name': 'OpenSSL',
            'version': '3.0.9',
        },
        {
            'type': 'cryptographic-asset',
            'bom-ref': 'cert/rsa-server',
            'name': 'server.pem',
            'cryptoProperties': {'assetType': 'certificate', 'oid': '1.2.840.113549.1.1.11'},
        },
    ],
}

# CycloneDX 1.7 CBOM: ML-KEM TLS protocol, OpenSSL 3.5, RHEL 10.
CBOM_1_7 = {
    'bomFormat': 'CycloneDX',
    'specVersion': '1.7',
    'metadata': {'component': {'name': 'rhel-10.1-web', 'properties': [{'name': 'os', 'value': 'rhel-10.1'}]}},
    'components': [
        {
            'type': 'cryptographic-asset',
            'bom-ref': 'protocol/tls-1.3',
            'name': 'TLS 1.3',
            'cryptoProperties': {
                'assetType': 'protocol',
                'protocolProperties': {'type': 'tls'},
                'relatedCryptoMaterialProperties': {
                    'relatedCryptoAssets': [{'ref': 'algorithm/x25519mlkem768'}],
                },
            },
        },
        {
            'type': 'library',
            'bom-ref': 'library/openssl',
            'name': 'OpenSSL',
            'version': '3.5.0',
        },
    ],
}


def test_builtin_finds_failures_on_1_6():
    result = _run_module({'cbom': CBOM_1_6, 'policy_engine': 'builtin'})
    assert result['changed'] is False
    assert result['cbom_spec_version'] == '1.6'
    assert result['policy_engine_used'] == 'builtin'
    assert result['compliant'] is False
    fails = [f for f in result['findings'] if f['status'] == 'fail']
    rule_ids = {f['rule_id'] for f in fails}
    assert 'pqc_cbom_protocol_mlkem' in rule_ids
    assert 'pqc_cbom_openssl_version' in rule_ids
    assert 'pqc_cbom_certificate_signature' in rule_ids
    assert 'pqc_cbom_rpm_supply_chain' in rule_ids


def test_builtin_passes_compliant_1_7():
    result = _run_module({'cbom': CBOM_1_7, 'policy_engine': 'builtin'})
    assert result['cbom_spec_version'] == '1.7'
    assert result['compliant'] is True
    assert result['summary']['fail'] == 0
    assert all(f['status'] == 'pass' for f in result['findings'])


def test_plan_maps_nginx_protocol_to_available_role():
    result = _run_module({'cbom': CBOM_1_6, 'policy_engine': 'builtin'})
    plan = result['remediation_plan']
    roles = {entry['role']: entry for entry in plan}
    assert roles['remediate_nginx_tls']['available'] is True
    assert roles['remediate_nginx_tls']['automation'] == 'ansible'
    assert 'rhel-9.7-web' in roles['remediate_nginx_tls']['hosts']


def test_plan_reports_manual_roles_as_unavailable():
    result = _run_module({'cbom': CBOM_1_6, 'policy_engine': 'builtin'})
    plan = result['remediation_plan']
    roles = {entry['role']: entry for entry in plan}
    assert roles['upgrade_openssl']['available'] is False
    assert roles['upgrade_openssl']['automation'] == 'manual'
    assert roles['reissue_certificate_pqc']['available'] is False


def test_remediation_map_override():
    result = _run_module({
        'cbom': CBOM_1_6,
        'policy_engine': 'builtin',
        'remediation_map': {
            'pqc_cbom_protocol_mlkem': {
                'role': 'my_org.remediate_tls',
                'automation': 'ansible',
                'available': True,
            },
            'pqc_cbom_protocol_tls13': {
                'role': 'my_org.remediate_tls',
                'automation': 'ansible',
                'available': True,
            },
        },
    })
    plan = result['remediation_plan']
    assert any(entry['role'] == 'my_org.remediate_tls' for entry in plan)
    assert not any(entry['role'] == 'remediate_nginx_tls' for entry in plan)


def test_cff_input_passthrough():
    cff = {
        'version': '1.0.0',
        'scan_metadata': {'scan_id': 'pqc-abc'},
        'findings': [
            {
                'rule_id': 'pqc_sshd_kex_algorithms',
                'title': 'SSHD Key Exchange Algorithms Include PQC',
                'status': 'fail',
                'severity': 'medium',
                'category': 'SSH Configuration',
                'description': 'KEX must include PQC.',
                'remediation': {'role': 'remediate_sshd', 'available': True, 'disruption': 'low'},
                'host': 'web01',
            },
            {
                'rule_id': 'pqc_openssl_mlkem_support',
                'title': 'OpenSSL ML-KEM Support',
                'status': 'pass',
                'remediation': {'role': 'upgrade_openssl', 'available': False, 'disruption': 'high'},
                'host': 'web01',
            },
        ],
        'summary': {'total': 2, 'pass': 1, 'fail': 1},
    }
    result = _run_module({'cbom': cff})
    assert result['policy_engine_used'] == 'cff'
    assert len(result['findings']) == 2
    assert result['summary']['fail'] == 1
    plan = result['remediation_plan']
    assert any(entry['role'] == 'remediate_sshd' and entry['available'] for entry in plan)
    # pass findings do not enter the plan
    assert not any(entry['role'] == 'upgrade_openssl' for entry in plan)


def test_auto_engine_falls_back_to_builtin_without_opa():
    with patch('shutil.which', return_value=None):
        result = _run_module({'cbom': CBOM_1_6, 'policy_engine': 'auto'})
    assert result['policy_engine_used'] == 'builtin'


def test_opa_engine_fails_without_binary():
    with patch('shutil.which', return_value=None):
        result = _run_module({'cbom': CBOM_1_6, 'policy_engine': 'opa'})
    assert result['failed'] is True
    assert 'opa' in result['msg']


def test_unsupported_spec_version_fails():
    result = _run_module({'cbom': {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'components': []}})
    assert result['failed'] is True
    assert 'specVersion' in result['msg']


def test_non_document_input_fails():
    result = _run_module({'cbom': {'foo': 'bar'}})
    assert result['failed'] is True


def test_output_file_written(tmp_path):
    out = str(tmp_path / 'cbom-cff.json')
    result = _run_module({'cbom': CBOM_1_6, 'policy_engine': 'builtin', 'output_file': out})
    assert result['output_file'] == out
    with open(out) as handle:
        written = json.load(handle)
    assert written['version'] == '1.0.0'
    assert written['summary']['total'] == len(result['findings'])
    assert 'remediation_plan' in written


def test_findings_carry_aap_impact_and_host():
    result = _run_module({'cbom': CBOM_1_6, 'policy_engine': 'builtin'})
    for f in result['findings']:
        assert f['host'] == 'rhel-9.7-web'
        assert f['aap_impact'] in ('safe', 'caution')
        assert f['remediation']['automation'] in ('ansible', 'manual', 'none')


def test_collection_ssh_cbom_maps_to_remediate_sshd():
    cbom = {
        'bomFormat': 'CycloneDX',
        'specVersion': '1.6',
        'metadata': {'component': {'name': 'web01.example.com'}},
        'components': [
            {
                'type': 'cryptographic-asset',
                'bom-ref': 'protocol/ssh',
                'name': 'SSH service (sshd)',
                'cryptoProperties': {
                    'assetType': 'protocol',
                    'protocolProperties': {'type': 'ssh'},
                },
                'properties': [
                    {'name': 'pqc:algorithms', 'value': 'curve25519-sha256'},
                    {'name': 'pqc:service', 'value': 'ssh'},
                ],
            },
        ],
    }
    result = _run_module({'cbom': cbom, 'policy_engine': 'builtin'})
    ssh = [f for f in result['findings'] if f['rule_id'] == 'pqc_cbom_ssh_kex']
    assert ssh[0]['status'] == 'fail'
    assert ssh[0]['remediation']['role'] == 'remediate_sshd'
    plan = result['remediation_plan']
    assert any(entry['role'] == 'remediate_sshd' and 'web01.example.com' in entry['hosts'] for entry in plan)


def test_crypto_policy_default_ospp_maps_to_role():
    cbom = {
        'bomFormat': 'CycloneDX',
        'specVersion': '1.6',
        'metadata': {'component': {'name': 'web01'}},
        'properties': [{'name': 'rhel:crypto-policy:profile', 'value': 'DEFAULT:OSPP'}],
        'components': [],
    }
    result = _run_module({'cbom': cbom, 'policy_engine': 'builtin'})
    policy = [f for f in result['findings'] if f['rule_id'] == 'pqc_cbom_crypto_policy']
    assert len(policy) == 1
    assert policy[0]['status'] == 'fail'
    assert policy[0]['remediation']['role'] == 'remediate_crypto_policy'


def test_absent_crypto_policy_property_adds_no_finding():
    result = _run_module({'cbom': CBOM_1_6, 'policy_engine': 'builtin'})
    assert not any(f['rule_id'] == 'pqc_cbom_crypto_policy' for f in result['findings'])


def test_https_url_does_not_select_nginx():
    cbom = {
        'bomFormat': 'CycloneDX',
        'specVersion': '1.6',
        'metadata': {'component': {'name': 'web01'}},
        'components': [
            {
                'type': 'cryptographic-asset',
                'name': 'TLS 1.2',
                'cryptoProperties': {
                    'assetType': 'protocol',
                    'protocolProperties': {'type': 'tls'},
                },
                'properties': [{'name': 'url', 'value': 'https://app.example.com'}],
            },
        ],
    }
    result = _run_module({'cbom': cbom, 'policy_engine': 'builtin'})
    mlkem = [f for f in result['findings'] if f['rule_id'] == 'pqc_cbom_protocol_mlkem']
    assert mlkem[0]['remediation']['role'] == 'configure_tls13'
