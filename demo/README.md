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

## What the job templates do

| Template | Playbook | Vault |
| --- | --- | --- |
| PQC Discovery | `demo/playbooks/discover.yml` | No |
| PQC Remediation | `demo/playbooks/remediate_pqc.yml` | No |
| Issue classical certificate | `demo/playbooks/issue_certificate.yml` | Yes |

PQC remediation appends the `PQC` crypto-policy subpolicy when that module is installed, prepends SSH KEX algorithms OpenSSH actually supports, and sets nginx TLS groups that OpenSSL advertises. It does not reissue certificates. A classical Vault certificate still fails the PQC certificate checks.

The remediation template's extra vars and survey both default to dry run.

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
