=========================
pqc.ansible Release Notes
=========================

.. contents:: Topics

v1.0.0
======

Minor Changes
--------------

- Version bump to ``1.0.0`` for Validated Content readiness.
- Document Automation Hub install as the primary path; label community
  collection dependencies; add ``requirements.txt`` (``hvac>=2.1.0``) and
  ``CODEOWNERS``.

v0.4.0
======

Minor Changes
--------------

- Added ``ingest_cbom``, a module that evaluates a CycloneDX CBOM
  (specVersion 1.6 or 1.7) — or the collection's own CFF findings JSON —
  against the PQC readiness profile with an OPA Rego policy
  (``policies/cbom_pqc.rego``) and maps every failed condition to a
  remediation role. Evaluation prefers OPA when the ``opa`` binary or an
  ``opa_endpoint`` is configured and falls back to a built-in Python
  evaluation that mirrors the policy rule for rule. Each finding carries
  ``automation: ansible`` (correctable by the collection) or
  ``automation: manual`` (needs vendor action or a PQC CA, report-only),
  and the condition-to-role mapping is overridable with
  ``remediation_map``.
- Added ``remediate_from_plan``, a role that applies the automatable
  portion of an ``ingest_cbom`` remediation plan per host and reports
  manual interventions, and ``playbooks/remediate_from_cbom.yml``, a
  3-play flow (ingest → apply → validate).
- The execution environment installs the ``opa`` binary so
  ``ingest_cbom`` with ``policy_engine=opa`` works out of the box.
- Added RHEL 10 support: ``/etc/os-release`` discovery for RHEL 10.1+
  (native PQC) and RHEL 10.0 / 9.7+ (transitional), web TLS discovery for
  nginx and Apache, ``openssl list -kem-algorithms`` and provider checks,
  and crypto-policy scoring where ``DEFAULT`` passes on RHEL 10.1+.
- Added an OPA policy-feedback workflow: ``rules/pqc_readiness.yml`` is now
  a full 18-rule compliance profile with AAP-impact classifications, and
  demo playbooks qualify findings against ``demo/opa/pqc_compliance.rego``,
  publish a policy-feedback report, and verify remediation afterward.
- Added demo materials (explainer and
  ``demo/pqc-demo-animation.html``) for presenting the collection.
- Added ``crypto_posture_snapshot_windows``, a read-only Windows discovery
  role over WinRM: Schannel TLS supported groups (``Get-TlsEccCurve``) for
  ML-KEM hybrids, OpenSSH for Windows install/version state, and the
  certificate store. Produces a ``pqc_crypto_report`` fact with
  ``windows_tls_groups``/``windows_openssh``/``windows_certificates`` keys
  designed to plug into the existing ``normalize_pqc``/``generate_cbom``
  modules without changes to the Linux-oriented evaluators. Normalization
  support for those keys and a matching Schannel remediation role are not
  included yet.
- The execution environment now installs ``ansible.windows`` and
  ``pywinrm`` so WinRM-connected tasks (``crypto_posture_snapshot_windows``)
  work out of the box. Without ``pywinrm`` every task against a
  WinRM-connected host fails with "winrm or requests is not installed".
- PQC remediation is crypto-policy, SSH hybrid KEX, and nginx TLS groups.
  Vault certificate issuance is a separate classical path and does not
  change certificate findings.
- Discovery reads effective ``sshd -T`` configuration and scores crypto-policy
  from the profile name.
- OpenSSL version checks compare ``major.minor.patch``. Algorithm checks
  match PQC tokens, including ``sntrup``.
- AAP Controller demo playbooks live under ``demo/``. Collection tarballs
  omit that directory.
- Per-host and fleet HTML reports can now include CFF findings and CBOM
  components when ``pqc_write_cff``/``pqc_write_cbom`` are set alongside
  ``pqc_write_html_report`` in ``demo/playbooks/discover.yml``.
- ``demo/playbooks/discover.yml`` can publish rendered reports to another
  host (``pqc_report_publish_host``) under a timestamped ``runs/`` directory,
  with a generated run-history page linking to each run's fleet report.
- Added ``demo/playbooks/seed_pqc_issues.yml`` and
  ``demo/playbooks/revert_pqc_state.yml`` to seed a classical certificate
  for demos and revert PQC remediation/seeded state afterward.
- ``demo/playbooks/discover.yml`` can optionally ask an LLM
  (``pqc_llm_api_key``) to explain the security impact of failing CFF
  findings and add that explanation to the fleet report. Skipped entirely
  when no key is supplied.
- ``demo/playbooks/configure_aap.yml`` accepts ``demo_report_publish_host``/
  ``demo_report_publish_dest`` to add the report host to the inventory and
  bake ``pqc_report_publish_host`` into the PQC Discovery job template's
  ``extra_vars``. Without this, AAP-launched runs have no survey field for
  it and silently skip publishing, so reports never leave the job's
  ephemeral container.
- Added ``demo/playbooks/demo_cycle.yml`` and a ``PQC Demo Cycle`` job
  template that chains revert, seed, remediate (for real), and revert
  again into one repeatable launch instead of three separate job
  templates. A survey toggle can leave the remediated state in place
  instead of resetting it.
- Fixed the same infinite-recursion self-referential ``vars:`` bug as
  ``discover.yml`` in ``seed_pqc_issues.yml`` and ``revert_pqc_state.yml``.
  Caught live via the new PQC Demo Cycle job template, their first real
  execution.
- ``configure_aap.yml`` sets ``limit: all:!<report host>`` on PQC
  Remediation, Seed PQC Demo Issues, Revert PQC Demo State, and PQC Demo
  Cycle when ``demo_report_publish_host`` is set, so the report host is
  never itself seeded, remediated, or reverted.

v0.3.0
======

Minor Changes
--------------

- Added ``generate_cbom`` module — produces CycloneDX v1.6 Cryptography Bill
  of Materials (CBOM) from discovery data, conforming to ECMA-424.
- CBOM output includes ``nistQuantumSecurityLevel`` and
  ``classicalSecurityLevel`` annotations on all algorithm components.
- Discovery role now supports ``pqc_write_cbom`` toggle for inline CBOM
  generation during snapshot playbooks.
- Added ``pqc_collect_crypto_policy`` collector for RHEL crypto-policy
  evaluation (active profile, FIPS mode, local overrides).

v0.2.0
======

Major Changes
--------------

- Added full remediation pipeline with four independent domains:
  ``remediate_certificates``, ``remediate_crypto_policy``,
  ``remediate_nginx_tls``, ``remediate_sshd``.
- Added ``vault_deploy`` and ``vault_pki_setup`` roles for automated
  HashiCorp Vault CA deployment and PKI hierarchy configuration.
- Added ``vault_issue_cert`` role for automated certificate issuance from
  Vault Intermediate CA.
- All remediation roles support dry-run mode via ``*_dry_run`` variables.
- Pipeline playbook updated to ADR-003 Direct POST pattern (2-play layout).

Minor Changes
--------------

- Controller registration for an existing AAP lives in ``demo/playbooks/configure_aap.yml``.
- Added tag-based selective remediation in ``remediate.yml`` orchestrator.
- Remediation roles back up files before changing them.
- SSH remediation adds PQC KEX algorithms (``mlkem768x25519-sha256``,
  ``sntrup761x25519-sha512``) alongside classical algorithms.

v0.1.0
======

Major Changes
--------------

- Initial release.
- ``crypto_posture_snapshot`` role — read-only discovery across 7 categories:
  OpenSSL runtime, system certificates, nginx certificates, TLS services,
  SSH host keys, sshd configuration, and package versions.
- ``normalize_pqc`` module — transforms discovery data to Common Findings
  Format (CFF) v1.0.0 JSON.
- HTML and PDF report generation via Jinja2 templates.
- Support for RHEL 8 and RHEL 9 target hosts.
