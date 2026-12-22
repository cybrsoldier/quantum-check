// SPDX-License-Identifier: Apache-2.0

package p256

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"slices"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

func p256Key(cert *x509.Certificate) bool {
	key, elliptic := cert.PublicKey.(*ecdsa.PublicKey)
	return elliptic && key.Params().Name == "P-256"
}

type filed struct {
	item   engine.Observation
	cert   *x509.Certificate
	print  string
	target string
	counts bool
}

// shelf holds every certificate of a check, so that the chains can be put
// together again, also from several files.
type shelf struct {
	roots   *x509.CertPool
	now     time.Time
	all     []filed
	byName  map[string][]*x509.Certificate
	signers map[*x509.Certificate][]*x509.Certificate // The answers of issuers.
}

func newShelf(ctx context.Context, all []Files, roots *x509.CertPool, now time.Time) *shelf {
	s := &shelf{roots: roots, now: now,
		byName: map[string][]*x509.Certificate{}, signers: map[*x509.Certificate][]*x509.Certificate{}}
	known := map[string]*x509.Certificate{}
	for _, files := range all {
		for _, item := range files.Run.Observations {
			if len(item.Certificate) == 0 || ctx.Err() != nil {
				continue
			}
			key := fingerprint(item.Certificate)
			cert := known[key]
			if cert == nil {
				var err error
				if cert, err = x509.ParseCertificate(item.Certificate); err != nil {
					continue // It was read once before, so this does not happen.
				}
				known[key] = cert
				if cert.IsCA {
					s.byName[string(cert.RawSubject)] = append(s.byName[string(cert.RawSubject)], cert)
				}
			}
			s.all = append(s.all, filed{item, cert, key, files.Target.Name, files.Run.Counts(item)})
		}
	}
	return s
}

func fingerprint(raw []byte) string {
	print := sha256.Sum256(raw)
	return hex.EncodeToString(print[:])
}

func printOf(cert *x509.Certificate) string { return fingerprint(cert.Raw) }

// chains gives the ways from a certificate to a public root, or none. It gets
// only the authorities above this one, because many can have the same name.
func (s *shelf) chains(cert *x509.Certificate, authorities []*x509.Certificate) [][]*x509.Certificate {
	between := x509.NewCertPool()
	for _, authority := range authorities {
		between.AddCert(authority)
	}
	when := s.now
	if cert.NotBefore.After(when) {
		when = cert.NotBefore
	}
	chains, err := cert.Verify(x509.VerifyOptions{Roots: s.roots, Intermediates: between, CurrentTime: when,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		return nil
	}
	return chains
}

func hasP256(chain []*x509.Certificate) bool { return slices.ContainsFunc(chain, p256Key) }

// refused says if every chain that helps has an authority with P-256. When
// there is another chain, a browser can use that one. It does not help when it
// ends before the day and the certificate itself does not.
func refused(cert *x509.Certificate, chains [][]*x509.Certificate) bool {
	small := false
	for _, chain := range chains {
		if hasP256(chain[1:]) {
			small = true
		} else if cert.NotAfter.Before(Day) || !slices.ContainsFunc(chain[1:], func(above *x509.Certificate) bool { return above.NotAfter.Before(Day) }) {
			return false
		}
	}
	return small
}

// issuers are the certificates in the files that signed this one. An authority
// can have several, each signed by somebody else.
func (s *shelf) issuers(ctx context.Context, cert *x509.Certificate) []*x509.Certificate {
	if list, done := s.signers[cert]; done {
		return list
	}
	var list []*x509.Certificate
	for _, issuer := range s.byName[string(cert.RawIssuer)] {
		if ctx.Err() != nil {
			return list
		}
		if len(cert.AuthorityKeyId) != 0 && len(issuer.SubjectKeyId) != 0 && !bytes.Equal(cert.AuthorityKeyId, issuer.SubjectKeyId) {
			continue // Another authority with the same name. This is much quicker than a signature.
		}
		if cert.CheckSignatureFrom(issuer) == nil {
			list = append(list, issuer)
		}
	}
	s.signers[cert] = list
	return list
}

// above gives every authority over a certificate that is in the files, on all
// ways up. The open ones, which can be the certificate itself, are signed by
// somebody who is not in the files.
func (s *shelf) above(ctx context.Context, cert *x509.Certificate) (authorities, open []*x509.Certificate) {
	for next := []*x509.Certificate{cert}; len(next) != 0; {
		one := next[0]
		next = next[1:]
		if selfSigned(one) {
			continue
		}
		issuers := s.issuers(ctx, one)
		if len(issuers) == 0 {
			open = append(open, one)
		}
		for _, issuer := range issuers {
			if issuer != cert && !slices.Contains(authorities, issuer) {
				authorities, next = append(authorities, issuer), append(next, issuer)
			}
		}
	}
	return authorities, open
}

// The rules of the public authorities tie the hash to the curve: an authority
// with P-256 signs with SHA-256, and one with P-384 with SHA-384.
const (
	missingIssuer = "signed by an authority that is not in these files, with ECDSA and SHA-256; a public authority signs like this only with a P-256 key"
	missingRoot   = "an authority above it has a P-256 key, and these files do not show if the chain is a public one"
	brokenChain   = "it belongs to a public root and an authority above it has a P-256 key, but the chain could not be verified; a certificate in it can have ended"
	loneAuthority = "a public authority with a P-256 key; browsers refuse the certificates under it from 15 March 2027 on, and none that is still valid is in these files"
	openAuthority = "an authority with a P-256 key, and these files do not show if it is a public one"
	otherPurpose  = "it is not for websites, and a public authority above it has a P-256 key; Apple says that it refuses those authorities for every purpose from 15 March 2027 on"
	outOfTime     = "the time ran out before every certificate was looked at; a longer --timeout helps"
)

// forWebsites says if a browser would take the certificate for a website. One
// without a list of purposes is for all of them.
func forWebsites(cert *x509.Certificate) bool {
	return len(cert.ExtKeyUsage)+len(cert.UnknownExtKeyUsage) == 0 ||
		slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth) || slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageAny)
}

// certificates judges each certificate that counts. It gives the fingerprints
// of public authorities, whose keys are not the reader's to change.
func (a *Answer) certificates(ctx context.Context, s *shelf) map[string]bool {
	public, used := map[string]bool{}, map[string]bool{}
	b := &a.Browsers
	item := func(f filed, reason string) Item {
		return Item{Target: f.target, Place: f.item.Locator, Kind: kindOf(f.cert), NotAfter: f.item.NotAfter, Fingerprint: f.print, Reason: reason}
	}
	unsure := func(f filed, reason string) { add(&b.Check, item(f, reason)) }
	seen := map[string]bool{}
	again := func(f filed) bool { // The same certificate can be in one file twice.
		key := f.target + "\x00" + f.item.Locator + "\x00" + f.print
		before := seen[key]
		seen[key] = true
		return before
	}
	isPublic := func(cert *x509.Certificate) bool {
		print := sha256.Sum256(cert.Raw)
		return public[hex.EncodeToString(print[:])]
	}

	judged := map[string]bool{}
	for _, f := range s.all {
		if ctx.Err() != nil {
			break
		}
		if f.cert.IsCA && !judged[f.print] {
			judged[f.print] = true
			authorities, _ := s.above(ctx, f.cert)
			public[f.print] = len(s.chains(f.cert, authorities)) != 0
		}
	}
	for _, f := range s.all {
		if ctx.Err() != nil {
			return public
		}
		if f.cert.IsCA || !f.counts || again(f) {
			continue
		}
		website := forWebsites(f.cert)
		if website {
			b.Certificates++
		}
		if s.now.After(f.cert.NotAfter) {
			if website {
				b.Ended++
			}
			continue
		}
		authorities, open := s.above(ctx, f.cert)
		for _, authority := range authorities {
			used[printOf(authority)] = true
		}
		if chains := s.chains(f.cert, authorities); len(chains) != 0 {
			switch {
			case !refused(f.cert, chains):
			case website:
				add(&b.Affected, item(f, affectedReason(f.cert.NotAfter)))
			default:
				add(&a.Uses, item(f, otherPurpose))
			}
			continue
		}
		if !website {
			continue
		}
		switch small := hasP256(authorities); {
		case small && slices.ContainsFunc(authorities, func(one *x509.Certificate) bool { return selfSigned(one) && publicRoot(s, one) }):
			unsure(f, brokenChain)
		case small && len(open) != 0:
			unsure(f, missingRoot)
		case slices.ContainsFunc(open, func(one *x509.Certificate) bool { return one.SignatureAlgorithm == x509.ECDSAWithSHA256 }):
			unsure(f, missingIssuer)
		case len(open) == 0 && !slices.ContainsFunc(authorities, isPublic):
			b.Private++
		}
	}
	for _, f := range s.all {
		if ctx.Err() != nil {
			return public
		}
		if !f.cert.IsCA || !p256Key(f.cert) || used[f.print] || !f.counts || again(f) || s.now.After(f.cert.NotAfter) {
			continue
		}
		if public[f.print] && selfSigned(f.cert) {
			b.Lists++ // A root in a list of trusted authorities, such as a CA bundle.
			continue
		}
		b.Certificates++
		_, open := s.above(ctx, f.cert)
		switch {
		case public[f.print]:
			unsure(f, loneAuthority)
		case len(open) == 0:
			b.Private++
		default:
			unsure(f, openAuthority)
		}
	}
	return public
}

// publicRoot says if a certificate is one of the public roots, also when it
// has ended.
func publicRoot(s *shelf, cert *x509.Certificate) bool {
	chains, err := cert.Verify(x509.VerifyOptions{Roots: s.roots, Intermediates: x509.NewCertPool(), CurrentTime: cert.NotBefore, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return err == nil && len(chains) != 0
}

func selfSigned(cert *x509.Certificate) bool { return bytes.Equal(cert.RawIssuer, cert.RawSubject) }

func kindOf(cert *x509.Certificate) string {
	if cert.IsCA {
		return "authority"
	}
	return "certificate"
}
