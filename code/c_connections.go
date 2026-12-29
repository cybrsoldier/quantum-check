// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The calls of C and C++ that open a connection, and those that read a key or a
// certificate from a file, a store or a device. They are listed and never count.

const schannel = "schannel"

// opensTLS are the calls that take a method such as TLS_client_method().
var opensTLS = wordSet("SSL_CTX_new SSL_CTX_new_ex wolfSSL_CTX_new wolfSSL_CTX_new_ex")

// saysSchannel says if a file works with the TLS of Windows itself. The same
// calls are there for a login with NTLM or Kerberos.
func (s *boundSource) saysSchannel() bool {
	return s.headers[schannel] || bytes.Contains(s.text, []byte("SCHANNEL")) || bytes.Contains(s.text, []byte("UNISP_NAME")) || bytes.Contains(s.text, []byte("SCH_CRED"))
}

// windowsPackage says if a name can stand for TLS in AcquireCredentialsHandle.
func windowsPackage(value sourceArgument) bool {
	name := strings.ToLower(value.text + " " + value.inner)
	if strings.Contains(name, "unisp") || strings.Contains(name, "schannel") {
		return true
	}
	fixed := value.quoted || value.text == strings.ToUpper(value.text) // NTLMSP_NAME, "Negotiate" and the like.
	return !fixed && !strings.Contains(name, "ntlm") && !strings.Contains(name, "kerberos") && !strings.Contains(name, "negotiate")
}

// addCConnections adds them. The names were compared with the headers of
// OpenSSL 3.6, GnuTLS, libssh and libssh2 on 28 December 2026.
func addCConnections(add func(library, names string, rule sourceRule, read string, place int)) {
	reads, signs := byKey(engine.KeyLoading), byKey("signature")
	loads := func(kind string) sourceRule { return cKey(kind, engine.KeyLoading)[0] }

	openssl := func(names string, rule sourceRule) { add("openssl", names, rule, "", 0) }
	openssl("SSL_new BIO_new_ssl BIO_new_ssl_connect BIO_new_buffer_ssl_connect "+
		"TLS_method TLS_client_method TLS_server_method SSLv23_method SSLv23_client_method SSLv23_server_method "+
		"DTLS_method DTLS_client_method DTLS_server_method "+
		"OSSL_QUIC_client_method OSSL_QUIC_client_thread_method OSSL_QUIC_server_method", connectsTLS)
	for _, from := range []string{"PEM_read_", "PEM_read_bio_"} {
		openssl(from+"X509_CRL", readsRevoked)
		openssl(from+"X509_AUX "+from+"PKCS8 "+from+"PKCS8_PRIV_KEY_INFO "+from+"PrivateKey_ex "+from+"PUBKEY_ex", reads)
	}
	openssl("PEM_X509_INFO_read PEM_X509_INFO_read_ex PEM_X509_INFO_read_bio PEM_X509_INFO_read_bio_ex", reads)
	for _, what := range strings.Fields("PKCS12 X509 X509_REQ X509_PUBKEY PKCS8 PKCS8_PRIV_KEY_INFO PKCS8PrivateKey PrivateKey PrivateKey_ex PUBKEY PUBKEY_ex") {
		openssl("d2i_"+what+"_bio d2i_"+what+"_fp", reads)
	}
	openssl("d2i_X509_CRL d2i_X509_CRL_bio d2i_X509_CRL_fp X509_load_crl_file", readsRevoked)
	openssl("d2i_PKCS12 d2i_X509_AUX d2i_X509_REQ d2i_X509_PUBKEY d2i_PKCS8_PRIV_KEY_INFO d2i_AutoPrivateKey_ex d2i_PUBKEY_ex", reads)
	add("openssl", "d2i_PrivateKey d2i_PublicKey d2i_PrivateKey_ex", reads, "key", 0) // d2i_PrivateKey(EVP_PKEY_RSA, ...)
	openssl("ENGINE_load_private_key ENGINE_load_public_key ENGINE_load_ssl_client_cert OSSL_STORE_load", reads)
	for _, on := range []string{"SSL_CTX_use_", "SSL_use_"} {
		openssl(on+"PrivateKey_file "+on+"PrivateKey_ASN1 "+on+"certificate_file "+on+"certificate_ASN1 "+on+"certificate_chain_file", reads)
		openssl(on+"RSAPrivateKey "+on+"RSAPrivateKey_file "+on+"RSAPrivateKey_ASN1", loads("RSA"))
	}
	openssl("SSL_CTX_load_verify_locations SSL_CTX_load_verify_file SSL_CTX_load_verify_dir SSL_CTX_load_verify_store "+
		"SSL_CTX_set_default_verify_paths SSL_CTX_set_default_verify_file SSL_CTX_set_default_verify_dir SSL_CTX_set_default_verify_store "+
		"SSL_load_client_CA_file SSL_load_client_CA_file_ex", reads)
	openssl("X509_STORE_load_file X509_STORE_load_file_ex X509_STORE_load_path X509_STORE_load_store X509_STORE_load_store_ex "+
		"X509_STORE_load_locations X509_STORE_load_locations_ex X509_STORE_set_default_paths X509_STORE_set_default_paths_ex "+
		"X509_LOOKUP_load_file X509_LOOKUP_load_file_ex X509_LOOKUP_add_dir "+
		"X509_load_cert_file X509_load_cert_file_ex X509_load_cert_crl_file X509_load_cert_crl_file_ex", reads)
	openssl("X509_verify_cert X509_STORE_CTX_verify OCSP_basic_verify OCSP_basic_sign OCSP_basic_sign_ctx OCSP_request_verify OCSP_request_sign "+
		"PKCS7_sign PKCS7_sign_ex PKCS7_verify CMS_sign CMS_sign_ex CMS_verify", signs)
	openssl("PKCS7_encrypt PKCS7_encrypt_ex PKCS7_decrypt CMS_encrypt CMS_encrypt_ex CMS_decrypt", byKey("encryption"))

	wolf := func(names string, rule sourceRule) { add("wolfssl", names, rule, "", 0) }
	wolf("wolfSSL_new wolfTLS_client_method wolfTLS_server_method wolfSSLv23_method wolfSSLv23_client_method wolfSSLv23_server_method", connectsTLS)
	for _, on := range []string{"wolfSSL_CTX_use_", "wolfSSL_use_"} {
		wolf(on+"PrivateKey_file "+on+"PrivateKey_buffer "+on+"certificate_file "+on+"certificate_buffer "+on+"certificate_chain_file "+on+"certificate_chain_buffer", reads)
	}
	wolf("wolfSSL_CTX_load_verify_locations wolfSSL_CTX_load_verify_locations_ex wolfSSL_CTX_load_verify_buffer wolfSSL_CTX_load_system_CA_certs", reads)

	mbed := func(names string, rule sourceRule) { add("mbedtls", names, rule, "", 0) }
	mbed("mbedtls_x509_crl_parse mbedtls_x509_crl_parse_file mbedtls_x509_crl_parse_der", readsRevoked)
	mbed("mbedtls_x509_crt_parse_path mbedtls_x509_csr_parse_file mbedtls_x509_csr_parse_der", reads)
	mbed("mbedtls_x509_crt_verify mbedtls_x509_crt_verify_with_profile mbedtls_x509_crt_verify_restartable", signs)

	gnutls := func(names string, rule sourceRule) { add("gnutls", names, rule, "", 0) }
	const set = " gnutls_certificate_set_x509_"
	gnutls(set+"system_trust"+set+"trust_file"+set+"trust_mem"+set+"trust_dir"+
		set+"key_file"+set+"key_file2"+set+"key_mem"+set+"key_mem2"+set+"simple_pkcs12_file"+set+"simple_pkcs12_mem", reads)
	gnutls(set+"crl_file"+set+"crl_mem gnutls_x509_crl_import", readsRevoked)
	gnutls("gnutls_certificate_set_rawpk_key_file gnutls_certificate_set_rawpk_key_mem "+
		"gnutls_x509_trust_list_add_system_trust gnutls_x509_trust_list_add_trust_file gnutls_x509_trust_list_add_trust_mem gnutls_x509_trust_list_add_trust_dir "+
		"gnutls_x509_crt_import_url gnutls_x509_crt_list_import gnutls_x509_crt_list_import2 gnutls_x509_crt_list_import_url gnutls_x509_crq_import "+
		"gnutls_x509_privkey_import_openssl gnutls_x509_privkey_import_pkcs8 gnutls_pkcs12_import gnutls_pcert_import_x509_raw "+
		"gnutls_pubkey_import gnutls_pubkey_import_x509 gnutls_pubkey_import_x509_raw gnutls_pubkey_import_url gnutls_privkey_import_x509_raw gnutls_privkey_import_url", reads)
	for _, on := range []string{"gnutls_x509_privkey_import_", "gnutls_privkey_import_", "gnutls_pubkey_import_"} {
		gnutls(on+"rsa_raw", loads("RSA"))
		gnutls(on+"ecc_raw", loads("EC"))
		gnutls(on+"dsa_raw", loads("DSA"))
	}
	gnutls("gnutls_certificate_verify_peers gnutls_certificate_verify_peers2 gnutls_certificate_verify_peers3 "+
		"gnutls_x509_crt_verify gnutls_x509_crt_list_verify gnutls_x509_trust_list_verify_crt gnutls_x509_trust_list_verify_crt2", signs)

	for _, form := range []string{"", "A", "W"} {
		add(schannel, "AcquireCredentialsHandle"+form, connectsTLS, "package", 1)
		add(schannel, "InitializeSecurityContext"+form, connectsTLS, "", 0)
	}
	add(schannel, "AcceptSecurityContext", connectsTLS, "", 0)
	add("windows", "CryptQueryObject CertCreateCertificateContext CertAddEncodedCertificateToStore CryptAcquireCertificatePrivateKey "+
		"CryptImportKey CryptImportPublicKeyInfo CryptImportPublicKeyInfoEx CryptImportPublicKeyInfoEx2 NCryptOpenKey", reads, "", 0)
	add("windows", "CertGetCertificateChain", signs, "", 0)

	ssh := listed("SSH", "key_establishment")
	add("libssh", "ssh_connect ssh_bind_accept ssh_bind_accept_fd", ssh, "", 0)
	add("libssh", "ssh_pki_import_privkey_base64 ssh_pki_import_privkey_file ssh_pki_import_pubkey_base64 ssh_pki_import_pubkey_file "+
		"ssh_pki_import_cert_base64 ssh_pki_import_cert_file", reads, "", 0)
	add("libssh", "ssh_userauth_publickey ssh_userauth_publickey_auto ssh_userauth_agent", signs, "", 0)
	add("libssh2", "libssh2_session_handshake libssh2_session_startup", ssh, "", 0)
	add("libssh2", "libssh2_userauth_publickey libssh2_userauth_publickey_fromfile libssh2_userauth_publickey_fromfile_ex "+
		"libssh2_userauth_publickey_frommemory libssh2_userauth_hostbased_fromfile libssh2_userauth_hostbased_fromfile_ex libssh2_agent_userauth", signs, "", 0)
	add("openssh", "sshkey_read sshkey_fromb sshkey_load_private_cert", cKeyReads, "", 0)

	add("pkcs11-helper", "pkcs11h_openssl_getX509 pkcs11h_openssl_createSession pkcs11h_openssl_session_getX509 pkcs11h_openssl_session_getEVP", reads, "", 0)
	add("pkcs11-helper", "pkcs11h_openssl_session_getRSA", loads("RSA"), "", 0)
	add("pkcs11-helper", "pkcs11h_certificate_sign pkcs11h_certificate_signRecover pkcs11h_certificate_signAny pkcs11h_certificate_signAny_ex", signs, "mechanism", 1)
	add("pkcs11-helper", "pkcs11h_certificate_decrypt pkcs11h_certificate_unwrap pkcs11h_certificate_decryptAny", byKey("encryption"), "", 0)
}
