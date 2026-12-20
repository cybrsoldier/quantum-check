// SPDX-License-Identifier: Apache-2.0

package code

import "testing"

func TestTerraformKeys(t *testing.T) {
	checkBound(t, "main.tf", []boundCase{
		{"small key on one line", "resource \"tls_private_key\" \"c\" { algorithm = \"RSA\"\n rsa_bits = 1024 }\n", []string{"1 RSA 1024 key_generation at_risk"}},
		{"size before the method", "resource \"tls_private_key\" \"c\" {\n  rsa_bits  = 4096\n  algorithm = \"RSA\"\n}\n", []string{"3 RSA 4096 key_generation at_risk"}},
		{"size of a variable", "resource \"tls_private_key\" \"c\" {\n  algorithm = \"RSA\"\n  rsa_bits  = var.bits\n}\n", []string{"2 RSA key_generation at_risk"}},
		{"curves", "resource \"tls_private_key\" \"a\" {\n  algorithm = \"ECDSA\"\n  ecdsa_curve = \"P384\"\n}\nresource \"tls_private_key\" \"b\" {\n  algorithm = \"ECDSA\"\n}\nresource \"tls_private_key\" \"c\" {\n  algorithm = \"ED25519\"\n}\n",
			[]string{"2 ECC P-384 key_generation at_risk", "6 ECC key_generation at_risk", "9 Ed25519 signature at_risk"}},
		{"AWS keys", `resource "aws_kms_key" "sign" {
  customer_master_key_spec = "RSA_2048"
  key_usage                = "SIGN_VERIFY"
}
resource "aws_kms_key" "agree" {
  key_usage                = "KEY_AGREEMENT"
  customer_master_key_spec = "ECC_NIST_P256"
}
resource "aws_kms_key" "new" { customer_master_key_spec = "ML_DSA_65" }
resource "aws_kms_key" "plain" { customer_master_key_spec = "SYMMETRIC_DEFAULT" }
resource "aws_kms_key" "mac" { customer_master_key_spec = "HMAC_256" }
resource "aws_kms_key" "nothing" { description = "RSA_2048" }
resource "aws_kms_key" "later" { customer_master_key_spec = "RSA_9999_NEXT" }
resource "aws_acm_certificate" "web" {
  key_algorithm = "EC_prime256v1"
}
resource "aws_acmpca_certificate_authority" "ca" {
  certificate_authority_configuration {
    key_algorithm     = "RSA_4096"
    signing_algorithm = "SHA512WITHRSA"
  }
}
`, []string{"2 RSA 2048 signature at_risk", "7 ECC P-256 key_establishment at_risk", "9 ML-DSA 65 signature unknown", "13 RSA key_generation unknown",
			"15 ECC P-256 key_generation at_risk", "19 RSA 4096 signature at_risk"}},
		{"Azure keys", `resource "azurerm_key_vault_key" "a" {
  key_type = "RSA-HSM"
  key_size = 2048
}
resource "azurerm_key_vault_key" "b" {
  key_type = "EC"
  curve    = "P-256K"
}
resource "azurerm_key_vault_certificate" "c" {
  certificate_policy {
    key_properties {
      exportable = true
      key_size   = 1024
      key_type   = "RSA"
    }
  }
}
`, []string{"2 RSA 2048 key_generation at_risk", "6 ECC secp256k1 key_generation at_risk", "14 RSA 1024 key_generation at_risk"}},
		{"Google keys", `resource "google_kms_crypto_key" "a" {
  version_template {
    algorithm = "RSA_SIGN_PSS_3072_SHA256"
  }
}
resource "google_kms_crypto_key" "b" {
  version_template { algorithm = "RSA_DECRYPT_OAEP_2048_SHA256" }
}
resource "google_kms_crypto_key" "c" {
  version_template { algorithm = "EC_SIGN_P256_SHA256" }
}
resource "google_kms_crypto_key" "d" {
  version_template { algorithm = "PQ_SIGN_ML_DSA_65" }
}
resource "google_kms_crypto_key" "e" {
  version_template { algorithm = "GOOGLE_SYMMETRIC_ENCRYPTION" }
}
resource "google_kms_crypto_key" "f" {
  version_template { algorithm = "HMAC_SHA1" }
}
resource "google_kms_crypto_key" "g" {
  version_template { algorithm = "SOMETHING_NEW" }
}
resource "google_privateca_certificate_authority" "h" {
  key_spec { algorithm = "EC_P384_SHA384" }
}
`, []string{"3 RSA 3072 signature at_risk", "7 RSA 2048 key_generation at_risk", "10 ECC P-256 signature at_risk", "13 ML-DSA 65 signature unknown",
			"19 HMAC-SHA-1 mac at_risk", "22 key_generation unknown", "25 ECC P-384 signature at_risk"}},
	})
}

func TestTerraformTLS(t *testing.T) {
	checkBound(t, "lb.tf", []boundCase{
		{"old policy on one line", `resource "aws_lb_listener" "b" { ssl_policy = "ELBSecurityPolicy-2016-08" }`, []string{"1 legacy TLS protocol_configuration at_risk"}},
		{"AWS listeners", `resource "aws_lb_listener" "a" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}
resource "aws_lb_listener" "b" { ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09" }
resource "aws_lb_listener" "c" { ssl_policy = "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09" }
resource "aws_lb_listener" "d" { ssl_policy = "ELBSecurityPolicy-TLS19-2031-01" }
resource "aws_lb_listener" "e" { ssl_policy = var.policy }
resource "aws_lb_listener" "f" { ssl_policy = "ELBSecurityPolicy-${var.name}" }
resource "aws_lb_listener" "g" { protocol = "HTTPS" }
resource "aws_lb_listener" "h" { protocol = "HTTP" }
`, []string{"3 TLS protocol_configuration unknown", "5 X25519MLKEM768 key_establishment unknown", "6 legacy TLS protocol_configuration at_risk",
			"6 X25519MLKEM768 key_establishment unknown", "7 TLS protocol_configuration unknown", "8 TLS protocol_configuration unknown",
			"9 TLS protocol_configuration unknown", "10 TLS protocol_configuration unknown"}},
		{"classic load balancer", `resource "aws_load_balancer_policy" "p" {
  policy_attribute {
    name  = "Protocol-TLSv1"
    value = "true"
  }
  policy_attribute {
    name  = "Protocol-SSLv3"
    value = false
  }
  policy_attribute {
    name  = "DES-CBC3-SHA"
    value = true
  }
  policy_attribute {
    name  = "Reference-Security-Policy"
    value = "ELBSecurityPolicy-TLS-1-2-2017-01"
  }
}
`, []string{"3 legacy TLS protocol_configuration at_risk", "11 3DES protocol_configuration at_risk", "15 TLS protocol_configuration unknown"}},
		{"other AWS services", `resource "aws_cloudfront_distribution" "d" {
  origin {
    custom_origin_config {
      origin_ssl_protocols = ["TLSv1.2", "TLSv1.1"]
    }
  }
  viewer_certificate {
    minimum_protocol_version = "TLSv1.2_2021"
  }
}
resource "aws_api_gateway_domain_name" "g" {
  security_policy = "TLS_1_0"
}
resource "aws_opensearch_domain" "o" {
  domain_endpoint_options {
    tls_security_policy = "Policy-Min-TLS-1-0-2019-07"
  }
}
`, []string{"4 legacy TLS protocol_configuration at_risk", "8 TLS protocol_configuration unknown", "12 legacy TLS protocol_configuration at_risk", "16 legacy TLS protocol_configuration at_risk"}},
		{"Azure", `resource "azurerm_storage_account" "s" {
  min_tls_version = "TLS1_0"
}
resource "azurerm_linux_web_app" "w" {
  site_config {
    minimum_tls_version = 1.1
  }
}
resource "azurerm_mssql_server" "m" { minimum_tls_version = "1.2" }
resource "azurerm_application_gateway" "g" {
  ssl_policy {
    policy_name = "AppGwSslPolicy20150501"
  }
  dynamic "ssl_profile" {
    for_each = var.profiles
    content {
      ssl_policy {
        min_protocol_version = "TLSv1_2"
        cipher_suites = [
          "TLS_RSA_WITH_3DES_EDE_CBC_SHA", # old
          "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        ]
      }
    }
  }
}
`, []string{"2 legacy TLS protocol_configuration at_risk", "6 legacy TLS protocol_configuration at_risk", "9 TLS protocol_configuration unknown",
			"12 legacy TLS protocol_configuration at_risk", "12 3DES protocol_configuration at_risk", "18 TLS protocol_configuration unknown", "19 3DES protocol_configuration at_risk"}},
		{"Google", `resource "google_compute_ssl_policy" "a" {
  profile         = "COMPATIBLE"
  min_tls_version = "TLS_1_1"
}
resource "google_compute_ssl_policy" "b" {
  profile         = "RESTRICTED"
  min_tls_version = "TLS_1_0"
}
resource "google_compute_ssl_policy" "c" {
  min_tls_version           = "TLS_1_2"
  post_quantum_key_exchange = "ENABLED"
}
resource "google_compute_ssl_policy" "d" {
  profile = "MODERN"
}
`, []string{"2 3DES protocol_configuration at_risk", "3 legacy TLS protocol_configuration at_risk", "7 TLS protocol_configuration unknown",
			"10 TLS protocol_configuration unknown", "11 X25519MLKEM768 key_establishment unknown", "13 TLS protocol_configuration unknown"}},
	})
}

func TestTerraformWithoutFindings(t *testing.T) {
	checkBound(t, "quiet.tf", []boundCase{
		{"comments", "# resource \"tls_private_key\" \"a\" { algorithm = \"RSA\" }\n// resource \"tls_private_key\" \"a\" { algorithm = \"RSA\" }\n/* resource \"tls_private_key\" \"a\" {\n algorithm = \"RSA\" } */\n", nil},
		{"text", "locals {\n  note = \"resource \\\"tls_private_key\\\" \\\"a\\\" { algorithm = \\\"RSA\\\" }\"\n  long = <<-EOT\n    resource \"tls_private_key\" \"a\" {\n      algorithm = \"RSA\"\n    }\n    EOT\n}\n", nil},
		{"no resource", "variable \"algorithm\" {\n  default = \"RSA\"\n}\ndata \"tls_private_key\" \"x\" {\n  algorithm = \"RSA\"\n}\n", nil},
		{"another resource", "resource \"example_thing\" \"x\" {\n  algorithm = \"RSA\"\n  ssl_policy = \"ELBSecurityPolicy-2016-08\"\n  min_tls_version = \"TLS1_0\"\n}\n", nil},
		{"a map of the resource", "resource \"aws_lb_listener\" \"x\" {\n  tags = { ssl_policy = \"ELBSecurityPolicy-2016-08\" }\n}\n", nil},
		{"a private key", "resource \"aws_iam_server_certificate\" \"x\" {\n  private_key = \"synthetic-value\"\n}\n", nil},
	})
	checkBound(t, "after.tf", []boundCase{
		{"after a text with a template", "locals {\n  a = \"${join(\"}\", [\"{\", \"\\\"\"])} $${x}\"\n  b = <<EOT\n\"unclosed ${\nEOT\n}\nresource \"tls_private_key\" \"a\" {\n  algorithm = \"RSA\"\n}\n",
			[]string{"8 RSA key_generation at_risk"}},
		{"computed", "resource \"tls_private_key\" \"a\" {\n  algorithm = var.new ? \"ECDSA\" : \"RSA\"\n}\nresource \"aws_kms_key\" \"b\" {\n  customer_master_key_spec = lookup(local.specs, \"RSA_2048\")\n}\n",
			[]string{"2 key_generation unknown", "5 key_generation unknown"}},
	})
}

func TestTerraformJSON(t *testing.T) {
	checkBound(t, "main.tf.json", []boundCase{
		{"resources", `{
  "resource": {
    "tls_private_key": {
      "a": {
        "algorithm": "RSA",
        "rsa_bits": 1024
      }
    },
    "aws_lb_listener": {
      "b": [{
        "ssl_policy": "ELBSecurityPolicy-2016-08"
      }],
      "c": {
        "ssl_policy": "${var.policy}"
      }
    },
    "aws_cloudfront_distribution": {
      "d": {
        "origin": [{"custom_origin_config": {
          "origin_ssl_protocols": ["TLSv1", "TLSv1.2"]
        }}]
      }
    }
  },
  "variable": {"tls_private_key": {"a": {"algorithm": "RSA"}}}
}`, []string{"5 RSA 1024 key_generation at_risk", "11 legacy TLS protocol_configuration at_risk", "14 TLS protocol_configuration unknown", "20 legacy TLS protocol_configuration at_risk"}},
	})
}
