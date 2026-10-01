# PQC demo on an existing AAP

This folder does not install Automation Controller. It registers job templates on a controller you already run, and it expects an execution environment that already contains `pqc.ansible`. Build that image from `ee/execution-environment.yml` and publish it under the name in `demo_ee_name`.

No tokens, passwords, or Vault init keys belong in git.

## Run order

1. Install `ansible.controller` from `demo/requirements.yml` on the machine that will configure the controller.
2. Copy `demo/group_vars/all.yml.example` to a vars file you do not commit. Set the organization, SCM URL, branch, execution environment name, and target hostnames.
3. Export controller auth: `CONTROLLER_HOST` and `CONTROLLER_OAUTH_TOKEN`, or `CONTROLLER_USERNAME` and `CONTROLLER_PASSWORD`.
4. Configure the controller. Pass secrets as extra vars:

```bash
ansible-playbook demo/playbooks/configure_aap.yml \
  -e @/path/to/demo-vars.yml \
  -e demo_ssh_private_key="$(cat ~/.ssh/id_ed25519)" \
  -e demo_vault_addr=https://vault.example.com:8200 \
  -e demo_vault_token="$VAULT_TOKEN"
```

5. Run **PQC Discovery**. It does not use Vault.
6. Run **PQC Remediation** and leave the three dry-run answers at `true`. Read the assessment.
7. Run **PQC Remediation** again and set dry run to `false` only for the controls you want to apply.
8. Run **PQC Discovery** again to confirm the fail counts dropped.
9. Run **Revert PQC Demo State** to return the hosts to the pre-remediation baseline before the next demo run.

## Repeatable demo loop

**Seed PQC Demo Issues** and **Revert PQC Demo State** let you run the same
story over and over without reprovisioning the lab hosts:

1. **Seed PQC Demo Issues** — writes a classical, quantum-vulnerable RSA
   certificate into a path `crypto_posture_snapshot` already scans
   (`/etc/pki/tls/certs`). Idempotent.
2. **PQC Discovery** (with Write CFF / Write CBOM / Write HTML report all
   `true`) — shows the seeded certificate, and anything else not yet
   remediated, as failing findings in the report.
3. **PQC Remediation** (dry run `false`) — applies the crypto-policy, SSH
   KEX, and nginx TLS fixes. It does not touch certificates, so the seeded
   certificate keeps failing until you replace it.
4. **PQC Discovery** again — compliance score goes up; the seeded
   certificate is still the one deliberate gap.
5. **Revert PQC Demo State** — strips the `PQC` crypto-policy subpolicy,
   removes the SSH KEX drop-in and nginx TLS snippet, and deletes the
   seeded certificate, so the hosts are back where step 1 started.

**PQC Demo Cycle** automates steps 1, 3, and 5 above (seed, remediate for
real, revert) as a single repeatable launch — run **PQC Discovery** before
and after it to narrate the "before"/"after" state as usual, but you no
longer click through three separate job templates between demo runs. It
resets hosts back to baseline at the end by default; set its "Leave
remediated state" survey answer to `true` to skip that final reset and
leave the fix in place for inspection.

`seed_pqc_issues.yml`, `remediate_pqc.yml`, and `revert_pqc_state.yml` all
target `hosts: all`, unlike `discover.yml`, which already excludes
`pqc_report_publish_host`. When `demo_report_publish_host` is set,
`configure_aap.yml` sets a matching `limit: all:!<report host>` on **PQC
Remediation**, **Seed PQC Demo Issues**, **Revert PQC Demo State**, and
**PQC Demo Cycle**, so the report host is never seeded, remediated, or
reverted — it only ever receives published reports.

## What the job templates do

| Template | Playbook | Vault |
| --- | --- | --- |
| PQC Discovery | `demo/playbooks/discover.yml` | No |
| PQC Remediation | `demo/playbooks/remediate_pqc.yml` | No |
| Seed PQC Demo Issues | `demo/playbooks/seed_pqc_issues.yml` | No |
| Revert PQC Demo State | `demo/playbooks/revert_pqc_state.yml` | No |
| PQC Demo Cycle | `demo/playbooks/demo_cycle.yml` | No |
| Issue classical certificate | `demo/playbooks/issue_certificate.yml` | Yes |

PQC remediation appends the `PQC` crypto-policy subpolicy when that module is installed, prepends SSH KEX algorithms OpenSSH actually supports, and sets nginx TLS groups that OpenSSL advertises. It does not reissue certificates. A classical Vault certificate still fails the PQC certificate checks.

The remediation template's extra vars and survey both default to dry run.

## Discovery reports

With **Write CFF**, **Write CBOM**, and **Write HTML report** all set to
`true`, `discover.yml`:

- normalizes each host's scan to a CFF v1.0.0 findings file and builds a
  CycloneDX v1.6 CBOM, both under `pqc_report_dir` (default
  `/tmp/pqc-reports` on the host that runs the playbook — the AAP execution
  environment's job container unless you set `pqc_report_dir` to a mounted
  path);
- renders `{{ inventory_hostname }}.html` per host and a fleet `index.html`
  from the same templates the collection ships
  (`roles/crypto_posture_snapshot/templates/`), with the CFF findings and
  CBOM components folded into those pages.

## AI explanation of failing findings (optional)

Set the **LLM API key** survey answer (or `-e pqc_llm_api_key=...` on the
CLI) and **Write CFF** to `true` to have `discover.yml` ask an LLM to
explain the security impact of the fleet's failing CFF findings and add
that explanation to the fleet report, under "AI Security Impact Analysis".

- Targets `http://ai.nostromo.io:8080/api/chat/completions` with model
  `qwen25-coder-14b:latest` by default. Override with `pqc_llm_api_url`
  and `pqc_llm_model`.
- Sends `Authorization: Bearer <pqc_llm_api_key>`. The survey field is a
  password type so the key is not shown in job output; do not pass it as
  a plain extra var in anything you commit or screenshot.
- Skipped entirely when no key is supplied, or when there are no failing
  findings to explain.
- The request retries 3 times before the job fails — there is no silent
  fallback, so an unreachable or misconfigured LLM endpoint fails the
  discovery job. Leave the key blank if you don't want that dependency.
- The response is LLM-generated: the report marks it as such and tells
  readers to verify technical claims before acting on them.

Set `pqc_report_publish_host` (and optionally `pqc_report_publish_dest`,
default `/var/www/reports/pqc`) to copy the rendered directory to a host
your inventory already includes, for example a lab host already serving
other reports over nginx.

**Running from AAP:** `pqc_report_publish_host` is not a survey question —
PQC Discovery's survey only covers Write CFF/CBOM/HTML report and the LLM
key. Without it set, every run still renders a report, but inside the
job's ephemeral container, which is deleted when the job finishes —
nothing reaches your report host and it will look like reports "stop
updating" even though discovery keeps succeeding. Set
`demo_report_publish_host` (and optionally `demo_report_publish_dest`) in
your `configure_aap.yml` vars and re-run it: that adds the host to the
inventory and bakes `pqc_report_publish_host` into the job template's
`extra_vars`, so every future PQC Discovery run publishes automatically.

Each publish lands under its own timestamped `runs/<run_id>/` directory
instead of overwriting the previous run, and `discover.yml` regenerates
`{{ pqc_report_publish_dest }}/index.html` as a run-history page: a table
of every run published to that host so far, newest first, each one
linking to that run's fleet report (`runs/<run_id>/index.html`). Open
`http://<report-host>:<port>/<path>/` to see the list and click into
any run.

## Vault

Vault must already be reachable, or deploy it first against the `vault` group:

```bash
ansible-playbook playbooks/vault_deploy.yml -i demo/inventory/hosts.yml.example
ansible-playbook playbooks/vault_pki_setup.yml \
  -e vault_addr=https://vault.example.com:8200 \
  -e vault_token=<token>
```

`demo/group_vars/vault.yml.example` sets `vault_unseal_from_init_file: true` for that lab host. The default in the collection is false, so a later sealed restart does not read `init-keys.json` unless you opt in.

Copy `demo/inventory/hosts.yml.example` before using it, and point the Vault play at the host that should run Vault.
