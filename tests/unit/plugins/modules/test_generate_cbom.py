# GNU General Public License v3.0+

"""Smoke test for generate_cbom."""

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


def exit_json(*args, **kwargs):
    if 'changed' not in kwargs:
        kwargs['changed'] = False
    raise AnsibleExitJson(kwargs)


def fail_json(*args, **kwargs):
    kwargs['failed'] = True
    raise AnsibleExitJson(kwargs)


@pytest.fixture(autouse=True)
def patch_module():
    with patch.object(basic.AnsibleModule, 'exit_json', exit_json):
        with patch.object(basic.AnsibleModule, 'fail_json', fail_json):
            yield


def _run_module(crypto_report):
    import importlib
    module_path = os.path.join(
        os.path.dirname(__file__), '..', '..', '..', '..',
        'plugins', 'modules', 'generate_cbom.py',
    )
    spec = importlib.util.spec_from_file_location('generate_cbom', module_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    set_module_args({'crypto_report': crypto_report})
    with pytest.raises(AnsibleExitJson) as exc_info:
        mod.main()
    return exc_info.value.args[0]


def test_cbom_document_includes_crypto_properties():
    result = _run_module({
        'host': 'cbom-host',
        'collected_at': '2026-06-01T12:00:00Z',
        'openssl_version': 'OpenSSL 3.5.0 8 Apr 2025',
        'openssl_tls1_3_groups': 'X25519MLKEM768',
        'system_certificates': [{
            'path': '/etc/pki/tls/certs/server.pem',
            'signature_algorithm': 'sha256WithRSAEncryption',
            'public_key_algorithm': 'rsaEncryption',
            'public_key_size': 2048,
            'subject': 'CN=cbom-host',
            'issuer': 'CN=CA',
            'expires': 'Dec 2027',
        }],
    })
    cbom = result['cbom']
    assert cbom['bomFormat'] == 'CycloneDX'
    assert cbom['specVersion'] == '1.6'
    with_crypto = [item for item in cbom['components'] if 'cryptoProperties' in item]
    assert len(with_crypto) > 0
    mlkem = [item for item in with_crypto if item.get('name') == 'X25519MLKEM768']
    assert len(mlkem) == 1
    assert mlkem[0]['properties'][0]['value'] == 'pqc'
