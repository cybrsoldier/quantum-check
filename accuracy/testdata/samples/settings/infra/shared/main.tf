variable "resource_group" {
  type    = string
  default = "parcel-prod"
}

variable "location" {
  type    = string
  default = "westeurope"
}

resource "azurerm_storage_account" "labels" {
  name                     = "parcellabels"
  resource_group_name      = var.resource_group
  location                 = var.location
  account_tier             = "Standard"
  account_replication_type = "ZRS"
  min_tls_version          = "TLS1_2"
}

resource "azurerm_key_vault_key" "manifest" {
  name         = "manifest-signing"
  key_vault_id = var.key_vault_id
  key_type     = "RSA"
  key_size     = 3072
  key_opts     = ["sign", "verify"]
}

variable "key_vault_id" {
  type = string
}

resource "google_compute_ssl_policy" "tracking" {
  name            = "tracking"
  min_tls_version = "TLS_1_1"
}

resource "google_kms_key_ring" "parcel" {
  name     = "parcel"
  location = "europe-west1"
}

resource "google_kms_crypto_key" "receipts" {
  name     = "receipts"
  key_ring = google_kms_key_ring.parcel.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm        = "EC_SIGN_P256_SHA256"
    protection_level = "HSM"
  }
}
