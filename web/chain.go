// SPDX-License-Identifier: Apache-2.0

package web

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"strings"
	"unicode"

	"github.com/cybrsoldier/quantum-check/engine"
)

// p256Note is about a plan of the browsers, and no finding. Chrome and Firefox
// say it on their own pages, read on 20 December 2026:
// blog.google/security/keeping-https-connections-safe-in-chrome and
// groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c. It is
// about the keys of authorities. The key of the website itself may be P-256.
const p256Note = "a certificate authority in this chain has a P-256 key; Chrome and Firefox say that they stop trusting such public chains on 15 March 2027, so ask for a certificate from another chain before that day"

// A longer name is cut. Anybody can have written it.
const longestName = 1000

// addChains keeps the chain that the server sent, and the one that this check
// trusts. When there are more of those, one without a P-256 authority comes
// first, because a browser can choose it too.
func addChains(out *engine.TLSObservation, served []*x509.Certificate, verified [][]*x509.Certificate) {
	out.ServedChain = links(served)
	for i, chain := range verified {
		if candidate := links(chain); i == 0 || !hasP256Authority(candidate) {
			out.VerifiedChain = candidate
			if !hasP256Authority(candidate) {
				return
			}
		}
	}
}

func hasP256Authority(chain []engine.CertificateLink) bool {
	for i, link := range chain {
		if i != 0 && link.Parameter == "P-256" {
			return true
		}
	}
	return false
}

// everyChainHasP256 relies on the order in addChains.
func everyChainHasP256(entry engine.TLSObservation) bool {
	return hasP256Authority(entry.VerifiedChain)
}

func links(chain []*x509.Certificate) []engine.CertificateLink {
	var out []engine.CertificateLink
	for _, cert := range chain {
		print, key := sha256.Sum256(cert.Raw), sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		link := engine.CertificateLink{
			Authority: cert.IsCA, Key: cert.PublicKeyAlgorithm.String(), Signature: cert.SignatureAlgorithm.String(),
			NotBefore: cert.NotBefore.UTC().Format(engine.CertificateTime), NotAfter: cert.NotAfter.UTC().Format(engine.CertificateTime),
			Fingerprint: hex.EncodeToString(print[:]), KeyPrint: hex.EncodeToString(key[:]),
			Subject: shownName(cert.Subject.String()), Issuer: shownName(cert.Issuer.String()),
		}
		switch public := cert.PublicKey.(type) {
		case *rsa.PublicKey:
			link.Bits = public.N.BitLen()
		case *ecdsa.PublicKey:
			link.Bits = public.Params().BitSize
			if public.Curve == elliptic.P256() || public.Curve == elliptic.P384() || public.Curve == elliptic.P521() {
				link.Parameter = public.Params().Name
			}
		case ed25519.PublicKey:
			link.Bits = len(public) * 8
		}
		out = append(out, link)
	}
	return out
}

// hideNames takes the names out, unless they were asked for.
func hideNames(run *engine.Run, entry *engine.TLSObservation) {
	if run.CertificateNames {
		return
	}
	for _, chain := range [][]engine.CertificateLink{entry.ServedChain, entry.VerifiedChain} {
		for i := range chain {
			chain[i].Subject, chain[i].Issuer = "", ""
		}
	}
}

func shownName(text string) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, text)
	if runes := []rune(text); len(runes) > longestName {
		text = string(runes[:longestName])
	}
	return text
}
