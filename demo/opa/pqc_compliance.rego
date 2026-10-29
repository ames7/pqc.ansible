package pqc.compliance

# PQC readiness policy for OPA.
#
# Evaluates the CFF v1.0.0 findings document and the CycloneDX v1.6 CBOM
# produced by pqc.ansible discovery (POSTed to OPA's data API, or loaded
# as data documents).
#
#   curl -s -X POST http://rhel02.nostromo.io:8181/v1/data/pqc/compliance \
#        -H 'Content-Type: application/json' \
#        -d '{"input": {"cff": <cff.json>, "cbom": <cbom.json>}}'
#
# The per-host CFF lands at:
#   http://rhel02.nostromo.io:8080/pqc/runs/<run_id>/<host>.cff.json
# the CBOM at:
#   http://rhel02.nostromo.io:8080/pqc/runs/<run_id>/<host>.cbom.json

import future.keywords.in

# --- Thresholds (tune per environment) ---

cff := input.cff

cbom := input.cbom

min_compliance_score := 80.0

# Findings that must pass for the host to be compliant, regardless of score.
must_pass := {
	"pqc_crypto_policy_profile",
	"pqc_sshd_kex_mlkem768_priority",
	"pqc_openssl_mlkem_support",
}

# Severities that block compliance when failing.
blocking_severities := {"critical", "high"}

# --- CFF: host-level verdict ---

host := input.cff.scan_metadata.host

score := cff.summary.compliance_score

failing := [f |
	some f in cff.findings
	f.status == "fail"
]

blocking_failures := [f |
	some f in failing
	f.severity in blocking_severities
]

must_pass_failures := [f |
	some f in failing
	f.rule_id in must_pass
]

# The host passes when: no must-pass findings failed, no blocking
# findings failed, and the CFF compliance score is at or above the floor.
default allow := false

allow if {
	count(must_pass_failures) == 0
	count(blocking_failures) == 0
	score >= min_compliance_score
}

# --- Controls out of compliance with the policy ---

# Every failing finding is a control out of compliance, ordered with the
# gate and blocking failures first.
out_of_compliance := array.concat(
	array.concat(
		[f |
			some f in cff.findings
			f.status == "fail"
			f.rule_id in must_pass
		],
		[f |
			some f in cff.findings
			f.status == "fail"
			not f.rule_id in must_pass
			f.severity in blocking_severities
		],
	),
	[f |
		some f in cff.findings
		f.status == "fail"
		not f.rule_id in must_pass
		not f.severity in blocking_severities
	],
)

# --- CBOM: quantum exposure ---

# CycloneDX 1.6 cryptoProperties: nistQuantumSecurityLevel == 0 means the
# primitive has no post-quantum security - harvest-now, decrypt-later
# exposure for anything with a long secrecy lifetime.
quantum_vulnerable_assets := [c |
	some c in cbom.components
	c.type == "cryptographic-asset"
	c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel == 0
]

pq_capable_assets := [c |
	some c in cbom.components
	c.type == "cryptographic-asset"
	c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel > 0
]

# Signature primitives are the long-lived exposure: a captured signature
# is valid for the certificate's lifetime, unlike ephemeral KEM shares.
vulnerable_signatures := [c |
	some c in quantum_vulnerable_assets
	c.cryptoProperties.algorithmProperties.primitive == "signature"
]

# --- Decision object (what OPA returns) ---

decision := {
	"host": host,
	"scan_id": cff.scan_metadata.scan_id,
	"allow": allow,
	"compliance_score": score,
	"min_required_score": min_compliance_score,
	"summary": {
		"total": cff.summary.total,
		"pass": cff.summary.pass,
		"fail": cff.summary.fail,
	},
	"blocking_failures": [f.rule_id | some f in blocking_failures],
	"must_pass_failures": [f.rule_id | some f in must_pass_failures],
	"out_of_compliance": out_of_compliance,
	"reasons": concat(", ", array.concat(
		[f.msg |
			some f in blocking_failures
			msg := sprintf("blocking failure: %s (%s)", [f.rule_id, f.severity])
		],
		[sprintf("compliance score %.1f below floor %.1f", [score, min_compliance_score]) |
			score < min_compliance_score
		],
	)),
	"quantum_exposure": {
		"total_assets": count(cbom.components),
		"quantum_vulnerable": count(quantum_vulnerable_assets),
		"pq_capable": count(pq_capable_assets),
		"vulnerable_signatures": count(vulnerable_signatures),
		"top_vulnerable": array.slice([c.name |
			some c in quantum_vulnerable_assets
			c.cryptoProperties.algorithmProperties.primitive == "signature"
		], 0, 10),
	},
}
