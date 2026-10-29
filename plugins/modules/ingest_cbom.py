#!/usr/bin/python
# -*- coding: utf-8 -*-

# GNU General Public License v3.0+

from __future__ import (absolute_import, division, print_function)
__metaclass__ = type

DOCUMENTATION = r'''
---
module: ingest_cbom
short_description: Ingest a CycloneDX CBOM and map failed PQC conditions to remediation roles
description:
  - Accepts a CycloneDX CBOM document (specVersion 1.6 or 1.7) from any scanner,
    or the collection's own CFF v1.0.0 findings JSON.
  - Evaluates the CBOM-expressible cryptographic conditions for a RHEL system
    (protocols, key-exchange algorithms, certificates, key material, OpenSSL
    version, pqrpm supply chain) with an OPA Rego policy
    (policies/cbom_pqc.rego) or a built-in Python equivalent.
  - Produces CFF-shaped findings with status pass/fail and a remediation plan
    that maps every failed condition to a collection role.
  - Findings whose remediation is automation "ansible" can be corrected by
    pqc.ansible.remediate_from_plan; automation "manual" findings need vendor
    action or a PQC CA and stay report-only.
  - Read-only evaluation — does not modify any system state.
version_added: "0.4.0"
options:
  cbom_file:
    description: Path to a CBOM (or CFF) JSON document on the controller.
    type: str
    required: false
  cbom:
    description: A CBOM (or CFF) document supplied inline as a dictionary.
    type: dict
    required: false
  policy_engine:
    description:
      - Which engine evaluates the CBOM.
      - C(auto) prefers OPA when the C(opa) binary is present and falls back
        to the built-in Python evaluation.
      - C(opa) requires OPA (fails without it) unless I(opa_endpoint) is set.
      - C(builtin) always uses the built-in Python evaluation, which mirrors
        the Rego policy rule for rule.
    type: str
    default: auto
    choices: [auto, opa, builtin]
  opa_endpoint:
    description: >
      Base URL of an OPA server for server-mode evaluation (POST to
      /v1/data/pqc/cbom). When set, no local C<opa> binary is needed.
    type: str
    required: false
  opa_policy_dir:
    description: >
      Directory holding the Rego policy. Defaults to the collection's
      policies/ directory (cbom_pqc.rego).
    type: str
    required: false
  remediation_map:
    description: >
      Optional override of the condition-to-role mapping, keyed by rule_id.
      Each entry may set role, automation (ansible|manual), available
      (bool) or disruption. Use it to point a condition class at your own
      role.
    type: dict
    required: false
  output_file:
    description: Optional path to write the normalized findings JSON.
    type: str
    required: false
  scan_id:
    description: Optional scan identifier for the output metadata.
    type: str
    required: false
author:
  - Red Hat Ansible Security Team (@ansible-security)
'''

EXAMPLES = r'''
- name: Evaluate a CBOM with OPA (falls back to builtin when opa is absent)
  pqc.ansible.ingest_cbom:
    cbom_file: /tmp/cbom-web01.json
  register: cbom_result

- name: Show the remediation plan
  ansible.builtin.debug:
    msg: "{{ cbom_result.remediation_plan }}"

- name: Force the built-in evaluation with a role override
  pqc.ansible.ingest_cbom:
    cbom_file: /tmp/cbom-web01.json
    policy_engine: builtin
    remediation_map:
      pqc_cbom_protocol_mlkem:
        role: my_org.remediate_tls
        automation: ansible
        available: true

- name: Evaluate against an OPA server
  pqc.ansible.ingest_cbom:
    cbom: "{{ lookup('file', 'cbom.json') | from_json }}"
    policy_engine: opa
    opa_endpoint: http://opa:8181
'''

RETURN = r'''
findings:
  description: CFF-shaped findings with pass/fail status and remediation blocks
  returned: always
  type: list
  elements: dict
summary:
  description: Aggregate counts (total, pass, fail, compliance_score)
  returned: always
  type: dict
remediation_plan:
  description: >
    Failed conditions grouped by role and host. Entries with available true
    can be run by pqc.ansible.remediate_from_plan; available false entries
    are report-only (manual intervention).
  returned: always
  type: list
  elements: dict
compliant:
  description: True when no finding fails.
  returned: always
  type: bool
policy_engine_used:
  description: Which engine produced the findings (opa, builtin or cff).
  returned: always
  type: str
cbom_spec_version:
  description: CycloneDX specVersion of the input document (CBOM input only).
  returned: when the input is a CBOM
  type: str
output_file:
  description: Path to the written output file (if requested)
  returned: when output_file is specified
  type: str
'''

import json
import os
import shutil
import subprocess

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pqc.ansible.plugins.module_utils.pqc_findings import (
    build_plan,
    build_summary,
    evaluate_cbom_builtin,
    get_aap_impact,
    short_hash,
)

CBOM_QUERY = 'data.pqc.cbom'
_OPA_TIMEOUT = 60


def load_document(module, params):
    """Load the CBOM (or CFF) document from file or inline dict."""
    if params.get('cbom') is not None:
        return params['cbom'], 'inline'
    path = params['cbom_file']
    try:
        with open(path, 'r') as handle:
            return json.load(handle), path
    except (IOError, OSError) as exc:
        module.fail_json(msg='Could not read CBOM file %s: %s' % (path, str(exc)))
    except ValueError as exc:
        module.fail_json(msg='CBOM file %s is not valid JSON: %s' % (path, str(exc)))


def validate_document(module, doc):
    """Validate the input document and return its kind."""
    if not isinstance(doc, dict):
        module.fail_json(msg='Input document must be a JSON object.')

    spec = str(doc.get('specVersion', ''))
    bom_format = str(doc.get('bomFormat', ''))
    if bom_format == 'CycloneDX':
        if spec not in ('1.6', '1.7'):
            module.fail_json(
                msg='Unsupported CycloneDX specVersion %s. This module accepts 1.6 and 1.7.' % (spec or '(missing)'))
        return 'cbom', spec

    if doc.get('version') == '1.0.0' and isinstance(doc.get('findings'), list):
        return 'cff', '1.0.0'

    module.fail_json(
        msg='Input is neither a CycloneDX 1.6/1.7 CBOM (bomFormat CycloneDX) '
            'nor a CFF v1.0.0 findings document.')


def _host_from_cbom(doc):
    metadata = doc.get('metadata') or {}
    component = metadata.get('component') or {}
    return component.get('name') or 'unknown'


def _findings_from_cff(doc, module):
    findings = []
    for f in doc.get('findings', []):
        if not isinstance(f, dict):
            module.fail_json(msg='CFF findings must be objects.')
        finding = dict(f)
        rem = finding.get('remediation') or {}
        if 'available' not in rem:
            rem['available'] = rem.get('automation') == 'ansible'
        finding['remediation'] = rem
        if 'host' not in finding:
            finding['host'] = 'unknown'
        findings.append(finding)
    return findings


def _evaluate_with_opa_server(module, endpoint, cbom):
    """POST the CBOM to an OPA server Data API and return the result value."""
    import urllib.error

    from ansible.module_utils.urls import open_url

    url = endpoint.rstrip('/') + '/v1/data/pqc/cbom'
    body = json.dumps({'input': cbom}).encode('utf-8')
    try:
        with open_url(
                url,
                data=body,
                headers={'Content-Type': 'application/json'},
                method='POST',
                timeout=_OPA_TIMEOUT,
        ) as response:
            payload = json.load(response)
    except urllib.error.URLError as exc:
        module.fail_json(msg='OPA server request to %s failed: %s' % (url, str(exc)))
    except ValueError as exc:
        module.fail_json(msg='OPA server at %s returned invalid JSON: %s' % (url, str(exc)))
    if 'result' not in payload:
        module.fail_json(msg='OPA server at %s returned no result for %s.' % (url, CBOM_QUERY))
    return payload['result']


def _evaluate_with_opa_binary(module, policy_dir, cbom):
    """Run `opa eval` locally and return the result value."""
    binary = shutil.which('opa')
    if binary is None:
        module.fail_json(
            msg='policy_engine=opa requires the opa binary on the controller '
                '(or set opa_endpoint for server mode).')

    command = [
        binary, 'eval',
        '--data', policy_dir,
        '--format', 'json',
        '--stdin-input',
        CBOM_QUERY,
    ]
    try:
        completed = subprocess.run(
            command,
            input=json.dumps(cbom).encode('utf-8'),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=_OPA_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        module.fail_json(msg='opa eval timed out after %s seconds.' % _OPA_TIMEOUT)
    except OSError as exc:
        module.fail_json(msg='Could not run opa eval: %s' % str(exc))

    if completed.returncode != 0:
        module.fail_json(
            msg='opa eval failed (rc=%s): %s' % (completed.returncode, completed.stderr.decode('utf-8', 'replace')[:2000]))

    try:
        output = json.loads(completed.stdout.decode('utf-8'))
    except ValueError as exc:
        module.fail_json(msg='opa eval returned invalid JSON: %s' % str(exc))

    results = output.get('result') or []
    if not results:
        module.fail_json(msg='opa eval produced no result for %s.' % CBOM_QUERY)
    expressions = results[0].get('expressions') or []
    if not expressions or 'value' not in expressions[0]:
        module.fail_json(msg='opa eval produced no value for %s.' % CBOM_QUERY)
    return expressions[0]['value']


def _normalize_engine_findings(raw_findings, module):
    """Validate and normalize findings from the OPA policy or builtin engine."""
    findings = []
    for f in raw_findings:
        if not isinstance(f, dict):
            module.fail_json(msg='Policy findings must be objects, got %s.' % type(f).__name__)
        finding = dict(f)
        rem = dict(finding.get('remediation') or {})
        automation = rem.get('automation', 'manual')
        rem['automation'] = automation
        if 'available' not in rem:
            rem['available'] = automation == 'ansible'
        finding['remediation'] = rem
        ev = dict(finding.get('evidence') or {})
        ev.setdefault('asset_ref', finding.get('asset_ref', ''))
        finding['evidence'] = ev
        findings.append(finding)
    return findings


def _post_process(findings, host):
    """Attach CFF fields the Backstage pipeline expects, like normalize_pqc."""
    for f in findings:
        f.setdefault('host', host)
        ev = f.get('evidence') or {}
        actual = str(ev.get('asset', '') or ev.get('os', ''))
        if ev.get('version'):
            actual = (actual + ' ' + str(ev['version'])).strip()
        f['actual_value'] = actual
        f['expected_value'] = f.get('description', '')
        f.setdefault('stig_id', '')
        f.setdefault('cis_id', '')
        f.setdefault('cce_id', '')
        f.setdefault('cci_id', '')
        f['scanner'] = 'pqc_cbom'
        rem = f.get('remediation') or {}
        f['disruption'] = rem.get('disruption', 'medium')
        impact = get_aap_impact(f.get('rule_id', ''))
        f['aap_impact'] = impact['impact']
        f['aap_impact_reason'] = impact['reason']
    return findings


def main():
    module = AnsibleModule(
        argument_spec=dict(
            cbom_file=dict(type='str', required=False, default=None),
            cbom=dict(type='dict', required=False, default=None),
            policy_engine=dict(type='str', default='auto', choices=['auto', 'opa', 'builtin']),
            opa_endpoint=dict(type='str', required=False, default=None),
            opa_policy_dir=dict(type='str', required=False, default=None),
            remediation_map=dict(type='dict', required=False, default=None),
            output_file=dict(type='str', required=False, default=None),
            scan_id=dict(type='str', required=False, default=None),
        ),
        required_one_of=[['cbom_file', 'cbom']],
        mutually_exclusive=[['cbom_file', 'cbom']],
        supports_check_mode=True,
    )

    params = module.params
    doc, source = load_document(module, params)
    doc_kind, spec_version = validate_document(module, doc)

    policy_dir = params['opa_policy_dir'] or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), '..', '..', 'policies')
    engine = params['policy_engine']
    endpoint = params['opa_endpoint']

    if doc_kind == 'cff':
        findings = _findings_from_cff(doc, module)
        engine_used = 'cff'
        compliant = all(f.get('status') == 'pass' for f in findings) and bool(findings)
    else:
        host = _host_from_cbom(doc)
        use_opa = engine == 'opa' or (engine == 'auto' and (
            bool(endpoint) or shutil.which('opa') is not None))
        if use_opa:
            if endpoint:
                result = _evaluate_with_opa_server(module, endpoint, doc)
            else:
                result = _evaluate_with_opa_binary(module, policy_dir, doc)
            findings = _normalize_engine_findings(result.get('findings', []), module)
            compliant = bool(result.get('compliant', False)) if findings else False
            engine_used = 'opa'
        else:
            findings = evaluate_cbom_builtin(doc)
            compliant = all(f.get('status') == 'pass' for f in findings) and bool(findings)
            engine_used = 'builtin'
        findings = _post_process(findings, host)

    summary = build_summary(findings)
    plan = build_plan(findings, params['remediation_map'])

    scan_id = params['scan_id'] or 'pqc-cbom-%s' % short_hash(str(source) + str(summary.get('total')))

    output_file = params['output_file']
    if output_file and not module.check_mode:
        output_dir = os.path.dirname(output_file)
        if output_dir and not os.path.exists(output_dir):
            os.makedirs(output_dir)
        with open(output_file, 'w') as handle:
            json.dump({
                'version': '1.0.0',
                'scan_metadata': {
                    'scan_id': scan_id,
                    'profile_id': 'pqc_cbom_readiness_v1',
                    'profile_name': 'Post-Quantum Cryptography CBOM Readiness',
                    'framework': 'CUSTOM',
                    'scanner': {'name': 'pqc_cbom', 'version': '1.0.0', 'tier': 1},
                    'policy_engine': engine_used,
                    'source': source,
                },
                'findings': findings,
                'summary': summary,
                'remediation_plan': plan,
            }, handle, indent=2)

    result = dict(
        changed=False,
        findings=findings,
        summary=summary,
        remediation_plan=plan,
        compliant=compliant,
        policy_engine_used=engine_used,
        output_file=output_file or '',
    )
    if doc_kind == 'cbom':
        result['cbom_spec_version'] = spec_version
    module.exit_json(**result)


if __name__ == '__main__':
    main()
