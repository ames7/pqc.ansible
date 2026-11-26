# Unit tests for the CBOM PQC readiness policy. Run: opa test policies/
package pqc.cbom_test

import rego.v1

import data.pqc.cbom

# --- fixtures ---------------------------------------------------------------

# CycloneDX 1.7 fleet CBOM: ML-KEM TLS, OpenSSL 3.5, PQC cert. All pass.
compliant_1_7 := {
	"bomFormat": "CycloneDX",
	"specVersion": "1.7",
	"metadata": {"component": {"name": "rhel-10.1-web", "properties": [{"name": "os", "value": "rhel-10.1"}]}},
	"components": [
		{
			"type": "cryptographic-asset",
			"bom-ref": "protocol/tls-1.3",
			"name": "TLS 1.3",
			"cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls"}, "relatedCryptoMaterialProperties": {"relatedCryptoAssets": [{"ref": "algorithm/x25519mlkem768"}]}},
		},
		{
			"type": "library",
			"bom-ref": "library/openssl",
			"name": "OpenSSL",
			"version": "3.5.0",
		},
		{
			"type": "cryptographic-asset",
			"bom-ref": "cert/pqc-server",
			"name": "server-cert-ml-dsa-65",
			"cryptoProperties": {"assetType": "certificate"},
		},
	],
}

# CycloneDX 1.6 CBOM: classical TLS protocol behind nginx, OpenSSL 3.0.9,
# RSA certificate, RSA private key.
classical_1_6 := {
	"bomFormat": "CycloneDX",
	"specVersion": "1.6",
	"metadata": {"component": {"name": "rhel-9.7-web"}},
	"components": [
		{
			"type": "cryptographic-asset",
			"bom-ref": "protocol/tls-1.2",
			"name": "TLS 1.2",
			"cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls"}},
			"properties": [{"name": "listener", "value": "nginx"}],
		},
		{
			"type": "library",
			"bom-ref": "library/openssl",
			"name": "OpenSSL",
			"version": "3.0.9",
		},
		{
			"type": "cryptographic-asset",
			"bom-ref": "cert/rsa-server",
			"name": "server.pem",
			"cryptoProperties": {"assetType": "certificate", "oid": "1.2.840.113549.1.1.11"},
		},
		{
			"type": "cryptographic-asset",
			"bom-ref": "key/host-rsa",
			"name": "id_rsa",
			"cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "private-key", "algorithmRef": "ssh-rsa"}},
		},
	],
}

# --- all-pass and all-fail ----------------------------------------------------

test_compliant_cbom_1_7_passes_every_condition if {
	result := cbom.findings with input as compliant_1_7
	count([f | some f in result; f.status == "fail"]) == 0
	cbom.compliant with input as compliant_1_7
}

test_classical_cbom_1_6_fails_every_condition if {
	result := cbom.findings with input as classical_1_6
	# TLS 1.2 fails both pqc_cbom_protocol_mlkem and pqc_cbom_protocol_tls13;
	# OpenSSL 3.0.9, the RSA certificate, the RSA private key and the missing
	# pqrpm on RHEL 9 fail one each.
	count([f | some f in result; f.status == "fail"]) == 6
	not cbom.compliant with input as classical_1_6
}

# --- rule-level behaviour ------------------------------------------------------

test_tls_protocol_without_mlkem_behind_nginx_maps_to_remediate_nginx_tls if {
	result := [f |
		some f in cbom.findings with input as classical_1_6
		f.rule_id == "pqc_cbom_protocol_mlkem"
		f.status == "fail"
	]
	count(result) == 1
	result[0].remediation.role == "remediate_nginx_tls"
	result[0].remediation.automation == "ansible"
}

test_tls_protocol_without_mlkem_unknown_listener_is_manual if {
	cbom_1_6_unknown := {
		"bomFormat": "CycloneDX",
		"specVersion": "1.6",
		"metadata": {"component": {"name": "rhel-9.7-web"}},
		"components": [
			{
				"type": "cryptographic-asset",
				"bom-ref": "protocol/tls-1.2",
				"name": "TLS 1.2",
				"cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls"}},
			},
		],
	}
	result := [f |
		some f in cbom.findings with input as cbom_1_6_unknown
		f.rule_id == "pqc_cbom_protocol_mlkem"
		f.status == "fail"
	]
	count(result) == 1
	result[0].remediation.role == "configure_tls13"
	result[0].remediation.automation == "manual"
}

test_tls_protocol_below_1_3_fails if {
	result := [f |
		some f in cbom.findings with input as classical_1_6
		f.rule_id == "pqc_cbom_protocol_tls13"
		f.status == "fail"
	]
	count(result) == 1
	result[0].evidence.version == "1.2"
}

test_classical_kex_algorithm_with_ssh_context_maps_to_remediate_sshd if {
	cbom_ssh := {
		"components": [
			{
				"type": "cryptographic-asset",
				"bom-ref": "algo/kex",
				"name": "curve25519-sha256",
				"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "key-agree"}},
				"properties": [{"name": "pqc:service", "value": "ssh"}],
			},
		],
	}
	result := [f |
		some f in cbom.findings with input as cbom_ssh
		f.rule_id == "pqc_cbom_algorithm_kex"
		f.status == "fail"
	]
	count(result) == 1
	result[0].remediation.role == "remediate_sshd"
	result[0].remediation.automation == "ansible"
}

test_pqc_kex_algorithm_passes if {
	cbom_pqc_kex := {
		"components": [
			{
				"type": "cryptographic-asset",
				"bom-ref": "algo/mlkem768",
				"name": "mlkem768x25519-sha256",
				"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "kem"}},
			},
		],
	}
	result := [f |
		some f in cbom.findings with input as cbom_pqc_kex
		f.rule_id == "pqc_cbom_algorithm_kex"
	]
	count(result) == 1
	result[0].status == "pass"
}

test_openssl_below_3_5_fails_manual_upgrade if {
	result := [f |
		some f in cbom.findings with input as classical_1_6
		f.rule_id == "pqc_cbom_openssl_version"
		f.status == "fail"
	]
	count(result) == 1
	result[0].remediation.role == "upgrade_openssl"
	result[0].remediation.automation == "manual"
}

test_openssl_3_5_passes if {
	result := [f |
		some f in cbom.findings with input as compliant_1_7
		f.rule_id == "pqc_cbom_openssl_version"
	]
	count(result) == 1
	result[0].status == "pass"
}

test_classical_certificate_fails_manual_reissue if {
	result := [f |
		some f in cbom.findings with input as classical_1_6
		f.rule_id == "pqc_cbom_certificate_signature"
		f.status == "fail"
	]
	count(result) == 1
	result[0].remediation.role == "reissue_certificate_pqc"
	result[0].remediation.automation == "manual"
}

test_classical_private_key_fails_manual_generation if {
	result := [f |
		some f in cbom.findings with input as classical_1_6
		f.rule_id == "pqc_cbom_key_material"
		f.status == "fail"
	]
	count(result) == 1
	result[0].remediation.role == "generate_pqc_ssh_hostkeys"
	result[0].remediation.automation == "manual"
}

# --- supply chain ---------------------------------------------------------------

test_rhel9_without_pqrpm_fails if {
	result := [f |
		some f in cbom.findings with input as classical_1_6
		f.rule_id == "pqc_cbom_rpm_supply_chain"
	]
	count(result) == 1
	result[0].status == "fail"
	result[0].remediation.role == "install_pqrpm"
	result[0].remediation.automation == "manual"
}

test_rhel9_with_pqrpm_passes if {
	cbom_pqrpm := {
		"metadata": {"component": {"name": "rhel-9.7", "properties": [{"name": "os", "value": "rhel-9.7"}]}},
		"components": [
			{"type": "library", "name": "pqrpm", "version": "1.0"},
		],
	}
	result := [f |
		some f in cbom.findings with input as cbom_pqrpm
		f.rule_id == "pqc_cbom_rpm_supply_chain"
	]
	count(result) == 1
	result[0].status == "pass"
}

test_rhel10_rpm_passes_without_pqrpm if {
	cbom_rhel10 := {
		"metadata": {"component": {"name": "rhel-10.1", "properties": [{"name": "os", "value": "rhel-10.1"}]}},
		"components": [],
	}
	result := [f |
		some f in cbom.findings with input as cbom_rhel10
		f.rule_id == "pqc_cbom_rpm_supply_chain"
	]
	count(result) == 1
	result[0].status == "pass"
}

# --- robustness -------------------------------------------------------------------

test_empty_components_yields_no_findings if {
	result := cbom.findings with input as {"components": []}
	count(result) == 0
}

test_https_property_does_not_select_nginx if {
	cbom_https := {
		"components": [
			{
				"type": "cryptographic-asset",
				"bom-ref": "protocol/tls-1.2",
				"name": "TLS 1.2",
				"cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls"}},
				"properties": [{"name": "url", "value": "https://app.example.com"}],
			},
		],
	}
	result := [f |
		some f in cbom.findings with input as cbom_https
		f.rule_id == "pqc_cbom_protocol_mlkem"
		f.status == "fail"
	]
	count(result) == 1
	result[0].remediation.role == "configure_tls13"
}

test_ssh_protocol_component_maps_to_remediate_sshd if {
	cbom_ssh_service := {
		"metadata": {"component": {"name": "web01"}},
		"components": [
			{
				"type": "cryptographic-asset",
				"bom-ref": "protocol/ssh",
				"name": "SSH service (sshd)",
				"cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "ssh"}},
				"properties": [
					{"name": "pqc:algorithms", "value": "curve25519-sha256"},
					{"name": "pqc:service", "value": "ssh"},
				],
			},
		],
	}
	result := [f |
		some f in cbom.findings with input as cbom_ssh_service
		f.rule_id == "pqc_cbom_ssh_kex"
		f.status == "fail"
	]
	count(result) == 1
	result[0].remediation.role == "remediate_sshd"
}

test_crypto_policy_default_ospp_maps_to_remediate_crypto_policy if {
	cbom_policy := {
		"metadata": {"component": {"name": "web01"}},
		"properties": [{"name": "rhel:crypto-policy:profile", "value": "DEFAULT:OSPP"}],
		"components": [],
	}
	result := [f |
		some f in cbom.findings with input as cbom_policy
		f.rule_id == "pqc_cbom_crypto_policy"
	]
	count(result) == 1
	result[0].status == "fail"
	result[0].remediation.role == "remediate_crypto_policy"
}

test_missing_crypto_policy_property_adds_no_finding if {
	result := [f |
		some f in cbom.findings with input as classical_1_6
		f.rule_id == "pqc_cbom_crypto_policy"
	]
	count(result) == 0
}

test_dh_inside_another_word_is_not_a_classical_kex if {
	cbom_word := {
		"components": [
			{
				"type": "cryptographic-asset",
				"bom-ref": "algo/adhoc",
				"name": "adhoc-kex",
				"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "key-agree"}},
			},
		],
	}
	result := [f |
		some f in cbom.findings with input as cbom_word
		f.rule_id == "pqc_cbom_algorithm_kex"
	]
	count(result) == 0
}

test_summary_counts_match_findings if {
	s := cbom.summary with input as classical_1_6
	s.total == s.pass + s.fail
	s.fail == 6
}
