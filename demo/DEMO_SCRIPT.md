# PQC Demo Script — 5 Minutes

**Flow:** seed → discover (CFF + CBOM + report) → read the report → remediate one finding → verify.

Everything in this demo is a real job template in AAP. No slides needed until the close, if at all.

---

## Background: why this matters (know it cold before you present)

### Why PQC is important

- **The threat is already here, even though the quantum computer isn't.**
  Quantum computers that can break RSA and ECC don't exist yet — but
  adversaries are capturing encrypted traffic **today** to decrypt once they
  do ("harvest now, decrypt later"). Anything with a long secrecy lifetime —
  health records, state secrets, IP, financial data — is already at risk.
- **The fix is standardized, and the clock is running.** NIST has finalized
  the quantum-resistant algorithms: **ML-KEM** for key encapsulation and
  **ML-DSA** for digital signatures. Governments and regulators are setting
  migration deadlines, and compliant cryptography is becoming a procurement
  and audit requirement, not a research topic.
- **The transition is a multi-year inventory problem.** You cannot migrate
  what you can't see. Legacy RSA/ECC lives in certificates, SSH host keys,
  TLS listeners, crypto-policies, and package tooling — scattered across
  every system, often undocumented. The first step of any PQC program is a
  trusted, current **cryptographic bill of materials** — which is exactly
  what this collection produces.
- **Mixed fleets are the norm.** Some RHEL 10.1+ hosts are PQC-native,
  others are transitional (9.7+), others can't get there yet. Every
  organization runs this mix today. Readiness is per-system, not fleet-wide.

### Why Ansible is a great fit for this problem

- **Discovery has to be read-only, agentless, and at scale — that's Ansible's
  home turf.** The scan runs over plain SSH with no agent to install, makes
  zero changes to the fleet, and fans out to hundreds of hosts in one job.
- **Visibility and remediation in the same automation.** Most tools stop at a
  report. Here, the same platform that found the issue also fixes it —
  crypto-policies, SSH KEX, nginx TLS — with **dry-run guardrails** and
  built-in validation (`sshd -t`, `nginx -t`) so changes can't ship blind.
- **Consistency at fleet scale.** Hand-fixing SSH configs across a fleet is
  how outages happen. Ansible applies the same tested change everywhere,
  idempotently — safe to re-run, safe to run tonight against production.
- **It meets teams where they already are.** No new console to adopt: the
  jobs run in **AAP** with its RBAC, credentials, surveys (the dry-run
  toggles), scheduling, and audit trail. Findings export to **CFF** and
  **CycloneDX CBOM**, so the report plugs into compliance dashboards and
  supply-chain tooling teams already use — including Backstage.
- **The report doubles as a work plan.** Because remediation knowledge lives
  in the automation, every finding is labeled automated (a role exists) or
  manual (file the change request). The scan output is the backlog.

---

## 0:00–0:30 — Set the scene (talk over the AAP dashboard)

> "Quantum computers don't exist yet, but adversaries are harvesting encrypted
> traffic today to decrypt later. NIST has standardized the replacements —
> ML-KEM, ML-DSA — but you can't transition what you can't see. This collection
> gives you three things in one platform job: discovery, a normalized
> compliance report, and automated remediation."

**Screen:** AAP → Job Templates. Have two visible: `PQC Discovery` and `PQC Remediation`.

---

## 0:30–1:00 — Seed the demo issue (or point at the pre-seeded state)

Run (or mention it ran before the demo): **`demo/playbooks/seed_pqc_issues.yml`**

> "To make this repeatable, we planted one classical certificate on every host —
> an RSA-2048 self-signed cert at `/etc/pki/tls/certs/pqc-demo.pem`. RSA-2048
> is exactly what a quantum computer will break. The fleet is otherwise a
> mix: some hosts are PQC-ready, some are transitional. That's realistic —
> that's everyone's fleet right now."

**Key line:** *the seeding playbook is idempotent and `revert_pqc_state.yml` resets everything — this demo can run 10 times in a row.*

---

## 1:00–2:00 — Run discovery: CFF + CBOM + report in one job

Launch the **PQC Discovery** job template. Extra vars:

```yaml
pqc_write_cff: true
pqc_write_cbom: true
pqc_write_html_report: true
```

While it runs (~10–30 s/host):

> "Watch what this job does with **zero changes to the fleet**. It's strictly
> read-only — no Vault credential even loaded. Per host it snapshots
> certificates, SSH host keys and KEX, active TLS services, and the system
> crypto-policy. On the controller it then normalizes everything into two
> standard formats: a **CFF v1.0.0** findings document scored against an
> 18-rule PQC readiness profile, and a **CycloneDX v1.6 CBOM** — the
> cryptographic bill of materials, same format your software supply chain
> tooling already speaks. Then it renders the HTML report you're about to see,
> and publishes it to the report host with a timestamped run history."

**Point at the output:** the normalize/generate_cbom task labels, then the final
task: `Wrote CFF, CBOM, and HTML output to /tmp/pqc-reports...`

**If you have `pqc_llm_api_key` configured:** mention the optional AI summary
that explains the failing findings in plain English in the fleet report.

---

## 2:00–3:30 — Read the report: where each system stands, what's automatic vs manual

Open the published report (report host → `runs/` → latest run → `index.html`).

### 2:00–2:30 — Fleet executive summary

Point at the summary cards:

> "One screen answers the board-level question: **where is each system?**
> *N* hosts scanned, *N* PQC-ready, *N* not ready — readiness means ML-KEM
> in the TLS 1.3 groups. Below that, the exposure counts: vulnerable SSH
> keys, vulnerable certs, vulnerable TLS services. And the number auditors
> care about: **average CFF compliance score** across the fleet, plus how many
> CBOM components are PQC-tagged."

### 2:30–3:00 — Per-host detail: where each system is

Scroll to the per-host sections.

> "Drill into any host. For each one you see its OS release and whether it's a
> PQC-capable platform — RHEL 10.1+ is PQC-native, 9.7+ is transitional — its
> crypto-policy, its SSH KEX list, and every certificate and key tagged
> `quantum_vulnerable`, `hybrid`, or `safe`. Our seeded RSA-2048 cert shows up
> here as vulnerable, with its CN and expiry."

### 3:00–3:30 — The remediation column: automatic vs manual

Scroll to the CFF findings table for a host. Point at the last column:

> "This is the column that turns a report into a plan. Every finding says
> **how it gets fixed**:
> - Findings with a colored role badge — `remediate_sshd`,
>   `remediate_crypto_policy`, `remediate_nginx_tls` — are **automated**:
>   there's a playbook in this collection that fixes them.
> - Findings with the gray **manual** badge are things automation can't safely
>   do for you yet — `upgrade_openssl` to 3.5+, `reissue_certificate_pqc`,
>   `generate_pqc_ssh_hostkeys`. Those need a change window or a CA that issues
>   ML-DSA certs.
>
> So the CFF report isn't just a score — it's your remediation backlog,
> pre-sorted into 'run the playbook' and 'file the change request'."

**Optional 10-second aside:** click a CBOM artifact next to the report —
> "and the CBOM for the same host drops into CycloneDX tooling, SBOM-style."

---

## 3:30–4:45 — Remediation example: fix SSH KEX with a dry run first

Go back to AAP and launch the **PQC Remediation** job template.

### 3:30–4:00 — Dry run (survey: all dry-run toggles = true)

> "We never apply crypto changes blind. The job template's survey defaults to
> dry-run. First pass: it re-scans, builds the proposed SSH drop-in that
> prepends `mlkem768x25519-sha256` to the existing KEX list — note, **prepends,
> never removes** classical algorithms, so Automation Controller can't lose SSH
> connectivity mid-job — then validates it with `sshd -t` and reports what
> *would* change. Zero writes."

### 4:00–4:45 — Apply and validate (survey: dry-run = false)

Relaunch with the dry-run toggles off. Limit scope if you like with
`--tags remediate_sshd` (or leave all tags for policy + nginx + SSH).

While it runs:

> "Same playbook, now writing the drop-in. The post-remediation validation play
> is built in — no separate verification job."

**Point at the final task output per host:**

```
=== Remediation check: <host> ===
Crypto policy: DEFAULT:TEST-PQ
SSH KEX: mlkem768x25519-sha256,...        <- PQC KEX now first
nginx -t: passed
```

> "The first KEX algorithm is the one Controller negotiates — it's now
> post-quantum."

**If time allows (10 s):** flip back to the report host and note that the next
discovery run will move this host's CFF score and readiness card — close the
loop: *discover → report → remediate → re-discover.*

---

## 4:45–5:00 — Close

> "One job gave us fleet-wide cryptographic visibility in CFF and CBOM formats,
> told us exactly which fixes are one playbook away and which need a change
> request, and then executed the fix with a dry-run guardrail and built-in
> validation. That's the PQC transition run like any other automation —
> repeatable, auditable, and safe to run against production tonight."

---

## Cheat sheet

| Minute | Screen | Job / artifact |
|--------|--------|----------------|
| 0:00 | AAP Job Templates | — (talk track) |
| 0:30 | (pre-run or live) | `demo/playbooks/seed_pqc_issues.yml` |
| 1:00 | AAP job output | `PQC Discovery` (`discover.yml`, CFF+CBOM+HTML on) |
| 2:00 | Fleet report | report host → `runs/<run_id>/index.html` — summary cards |
| 2:30 | Fleet report | per-host sections — where each system is |
| 3:00 | Fleet report | CFF findings table — automatic role badge vs `manual` |
| 3:30 | AAP job output | `PQC Remediation` dry run (survey toggles true) |
| 4:00 | AAP job output | `PQC Remediation` apply → validation block |
| 4:45 | Back to report | next run closes the loop |

## Rehearsal notes

- **Pre-demo checklist:** seed run completed; discovery run already published so the report is warm (run live discovery only if you can afford 30 s); survey toggles set correctly on both templates.
- **Timing risk:** the discovery job is the only variable-length segment. If hosts are slow, show the *previous* published run and narrate over the live job.
- **Fallback if remediation fails validation** (old OpenSSH without the PQC KEX): say so — "that's the guardrail working; `sshd -t` rejected the drop-in and the role rolled it back. That host goes on the manual list." The report column already predicted this.
- Reset with `demo/playbooks/revert_pqc_state.yml` (or run `demo_cycle.yml`) after the demo.
