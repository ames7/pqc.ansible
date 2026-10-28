# pqc.ansible — Features and Module Coverage

Post-Quantum Cryptography (PQC) readiness assessment, policy qualification, and
remediation for RHEL 8/9/10, delivered as an Ansible collection.

| Property | Value |
|----------|-------|
| Namespace | `pqc` |
| Collection | `ansible` |
| Version | 0.3.0 |
| Branch | `cbom-pac` |
| Platforms | RHEL 8, RHEL 9, RHEL 10, Windows (discovery) |
| License | GPL-3.0-or-later |

---

## The demo workflow

```
discover → report → qualify against policy → policy-feedback → remediate → new standing
```

| Step | AAP job template | What it produces |
|------|------------------|------------------|
| 1. Discover | `PQC Discovery` | CFF + CBOM + HTML report, published to the report host under a timestamped run |
| 2. Qualify | `PQC Policy Feedback` | **policy-feedback report**: the controls that are out of compliance with the policy, per host and fleet |
| 3. Remediate | `PQC Remediation` | Applies the fix (dry-run guardrails), with a built-in validation block |
| 4. Verify | `PQC Verify Remediation` | Re-scans and re-qualifies — the fresh run's policy-feedback report shows the **new standing** of the assets |

`Seed PQC Demo Issues`, `Revert PQC Demo State`, and `PQC Demo Cycle` make the
whole loop repeatable and resettable.

---

## Features

### Discovery (read-only, agentless)

Runs over plain SSH with no agent to install and makes zero changes to the fleet.

**Linux** — `crypto_posture_snapshot` role, 10 categories, all via native OS tools:

| Category | What it inspects |
|----------|------------------|
| OS release | `/etc/os-release` — classifies each host as PQC-native (RHEL 10.1+), transitional (RHEL 10.0, 9.7+), or unsupported |
| OpenSSL runtime | Version, TLS 1.3 groups, `openssl list -kem-algorithms`, `openssl list -providers` |
| System certificates | Public-key algorithms across `/etc/pki` |
| nginx certificates | SSL cert-chain algorithms |
| Web TLS protocols | nginx `ssl_protocols` and Apache `SSLProtocol` must be TLS 1.3 only |
| TLS services | Active listening ports, cipher suites, KEX, and a forced TLS 1.3 handshake on port 443 |
| SSH host keys | Key algorithms on disk and effective `HostKeyAlgorithms` |
| sshd configuration | KEX (including whether `mlkem768x25519-sha256` is first), ciphers, MACs — read via effective `sshd -T` |
| RHEL crypto-policy | Active profile, FIPS mode, local overrides. `TEST-PQ`/`PQ`/`PQC` pass; `NO-PQ` fails; on RHEL 10.1+ `DEFAULT` passes |
| Packages | OpenSSL versions, `dnf-plugin-multisig`, `pqrpm`, RPMv6 signature support |

Each category can be toggled independently (`pqc_collect_os_release`,
`pqc_collect_web_tls`, `pqc_collect_crypto_policy`, ...).

**Windows** — `crypto_posture_snapshot_windows` role, read-only over WinRM:
Schannel TLS groups (`Get-TlsEccCurve`) for ML-KEM hybrids, OpenSSH for Windows
install/version state, certificate store algorithms. Produces a
`pqc_crypto_report` fact with Windows-specific keys.

### Evaluation

- OS-aware scoring: the platform classification (native/transitional) changes
  the pass criteria — on RHEL 10.1+ a `DEFAULT` policy already passes.
- PQC token matching for algorithms: `mlkem`, `sntrup`, `kyber`, `bike`,
  `dilithium`, `falcon`.
- OpenSSL version comparisons on `major.minor.patch` with minimum-version
  checks.

### Output formats

| Format | Purpose |
|--------|---------|
| CFF v1.0.0 | Structured findings document, scored, per host and fleet. Every finding labels its fix as `automated` (a role exists) or `manual` (file the change request) — the report doubles as a remediation backlog |
| CycloneDX v1.6 CBOM | Cryptographic asset inventory (ECMA-424) with `classicalSecurityLevel` and `nistQuantumSecurityLevel` per asset, for supply-chain tooling |
| HTML reports | Per-host and fleet executive summary, published to a report host under timestamped `runs/` with a clickable run-history index and JSON listing API |
| LLM explanation | Optional plain-English explanation of the fleet's failing findings, added to the fleet report |

### Policy qualification (OPA)

- `demo/opa/pqc_compliance.rego` evaluates the CFF findings and the CBOM
  against a PQC readiness policy:
  - **Must-pass gates** that fail the host regardless of score:
    `pqc_crypto_policy_profile`, `pqc_sshd_kex_pqc_first`,
    `pqc_openssl_mlkem_support`
  - **Blocking severities** (`critical`, `high`)
  - **Minimum compliance score** (default 80.0, per-environment tuning knob)
  - **Quantum exposure** derived from `nistQuantumSecurityLevel == 0`,
    with signature primitives called out as the long-lived
    harvest-now-decrypt-later exposure
- Returns a decision object: verdict, score vs floor, blocking failures,
  gate failures, and the ordered list of controls out of compliance.
- **Policy-feedback report** (`PQC Policy Feedback` job) — per host and fleet:
  verdict, score vs floor, the out-of-compliance controls table (each with
  severity, what the policy requires, what was found, and the fix), and
  quantum-exposure cards. Published under the run's directory as
  `policy-feedback/`.
- OPA server deployed as a systemd service (`opa run --server --addr :8181`),
  evaluating over REST:
  `POST /v1/data/pqc/compliance/decision` with `{"input": {"cff": ..., "cbom": ...}}`.

### Remediation

| Role | What it does | Guardrails |
|------|--------------|------------|
| `remediate_crypto_policy` | Appends the PQC subpolicy to the active policy (e.g. `DEFAULT` → `DEFAULT:PQC`). Never changes the base policy | Skips when FIPS mode is enabled or the `.pmod` modules are missing; verifies the policy applied; restarts sshd asynchronously and waits for SSH |
| `remediate_sshd` | Prepends `mlkem768x25519-sha256` to the KEX list — never removes classical algorithms, so Automation Controller cannot lose SSH connectivity mid-job | Drop-in validated with `sshd -t` before writing |
| `remediate_nginx_tls` | nginx TLS group changes | Validated with `nginx -t` |

All three run assessment-first with **dry-run guardrails** (AAP survey toggles
default to dry-run = true). The remediation playbook ends with a built-in
post-remediation validation play — no separate verification job needed.

Certificate remediation is the classical Vault path:
`vault_deploy` → `vault_pki_setup` → `vault_issue_cert` (+ `remediate_certificates`).
Vault issuance is classical and does not change the PQC certificate findings.

### Verification (closed loop)

`PQC Verify Remediation` re-scans the fleet after remediation and re-qualifies
it against the policy. The fresh run's policy-feedback report **is** the
remediation report: it shows the new standing of the assets — the policy gate
(`pqc_crypto_policy_profile`) flips to passing, the compliance score moves, and
the per-control table updates.

### Platform and delivery

- AAP-native: 7 job templates registered idempotently by
  `demo/playbooks/configure_aap.yml` — PQC Discovery, PQC Remediation,
  Seed PQC Demo Issues, Revert PQC Demo State, PQC Demo Cycle,
  PQC Policy Feedback, PQC Verify Remediation — with RBAC, surveys, and an
  audit trail.
- Execution environment (`pqc-ansible-ee`) with `ansible.windows` + `pywinrm`,
  so WinRM-connected discovery works out of the box.
- EDA rulebook (`rules/pqc_readiness.yml`) mirroring the readiness rules for
  event-driven response.
- Report publishing: every discovery run lands on the report host under
  `runs/<run_id>/` with an HTML run-history index and a JSON listing API
  (`/api/list/pqc/runs/`), so each run keeps its own timestamped copy.

---

## Modules

### `pqc.ansible.normalize_pqc`

Short description: *Normalize PQC crypto posture report to Common Findings Format.*

Accepts the `pqc_crypto_report` fact from the discovery role and returns a CFF
v1.0.0 findings document: scored findings, a summary
(`total` / `pass` / `fail` / `compliance_score`), and per-finding metadata
(severity, category, check text, fix text, STIG/CIS/CCE/CCI identifiers, and
AAP disruption/impact annotations).

Per-category evaluators (each returns its own findings):

| Evaluator | What it scores |
|-----------|----------------|
| `evaluate_os_release` | OS version and PQC platform class (native/transitional/unsupported) |
| `evaluate_openssl` | OpenSSL version vs minimum, ML-KEM support in KEM lists, modern providers loaded |
| `evaluate_certificates` | Public-key algorithms across `/etc/pki`, tagged `quantum_vulnerable` / `hybrid` / `safe` |
| `evaluate_nginx_certificates` | nginx cert-chain algorithms |
| `evaluate_web_tls13` | nginx `ssl_protocols` and Apache `SSLProtocol` must be TLS 1.3-only |
| `evaluate_tls13_handshake` | Forced TLS 1.3 handshake on port 443 |
| `evaluate_tls_services` | Listening ports, cipher suites, KEX groups |
| `evaluate_ssh_host_keys` | Host-key algorithms on disk, effective `HostKeyAlgorithms` |
| `evaluate_sshd_config` | KEX list (ML-KEM-first check), ciphers, MACs |
| `evaluate_crypto_policy` | Active profile vs OS-aware readiness criteria, FIPS mode |
| `evaluate_rpm_supply_chain` | OpenSSL package versions, `dnf-plugin-multisig`, `pqrpm`, RPMv6 signatures |

Shared evaluation logic lives in `plugins/module_utils/pqc_eval.py`:
OpenSSL version parsing and minimum checks, PQC algorithm matching,
crypto-policy component parsing (`TEST-PQ`/`PQ`/`PQC` pass, `NO-PQ` fails),
OS-version parsing and platform classification, KEX position checks,
nginx/Apache protocol parsing, and RPM package/version checks. Unit-tested in
`tests/unit/plugins/modules/`.

### `pqc.ansible.generate_cbom`

Short description: *Generate a CycloneDX v1.6 Cryptography Bill of Materials (CBOM).*

Accepts the same `pqc_crypto_report` fact and emits a CycloneDX v1.6 CBOM:

- One `cryptographic-asset` component per discovered algorithm, key, and
  policy, with `cryptoProperties` carrying `assetType`, `primitive`,
  `parameterSetIdentifier`, `classicalSecurityLevel`, `nistQuantumSecurityLevel`,
  `cryptoFunctions`, and OIDs where known.
- Metadata binds the CBOM to the host (device component) and scan timestamp,
  with `operations` lifecycle phase.
- `dependencies` and `properties` sections for tooling integration.
- Assets with `nistQuantumSecurityLevel == 0` are the quantum-vulnerable set
  the OPA policy surfaces as exposure.

Unit-tested in `tests/unit/plugins/modules/test_generate_cbom.py`.

---

## Known gaps

- Windows CBOM normalization and a `remediate_schannel_tls` role are not yet
  included (Windows discovery is).
- Vault certificate issuance is classical only — no ML-DSA issuance path yet.
- Policy thresholds (score floor, must-pass set, blocking severities) are
  per-environment tuning knobs in the rego.
