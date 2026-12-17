// SPDX-License-Identifier: Apache-2.0

package engine

import "time"

// What Expiry says about the last day of a certificate.
const (
	Expired  = "expired"
	EndsSoon = "ends_soon"
)

// CertificateTime is how reports write the first and last moment of a certificate.
const CertificateTime = "2006-01-02T15:04:05Z"

// SmallRSABits is the size below which an RSA key is weak today, as in NIST
// SP 800-131A.
const SmallRSABits = 2048

// SmallKey says if the finding is an RSA key that is weak today.
func SmallKey(item Observation) bool {
	return item.Algorithm == "RSA" && item.Bits > 0 && item.Bits < SmallRSABits
}

// DaysLeft gives the whole days until a certificate ends. It is negative when
// the certificate has expired.
func DaysLeft(notAfter string, now time.Time) (days int, known bool) {
	end, err := time.Parse(CertificateTime, notAfter)
	if err != nil {
		return 0, false
	}
	left := end.Sub(now)
	if left < 0 {
		return -1, true
	}
	return int(left / (24 * time.Hour)), true
}

func expiry(notAfter string, now time.Time, notice int) string {
	days, known := DaysLeft(notAfter, now)
	switch {
	case !known:
		return ""
	case days < 0:
		return Expired
	case days < notice:
		return EndsSoon
	}
	return ""
}

// MarkExpiry notes each certificate that has expired or ends within the given
// number of days. It does not change a result: an old certificate in a source
// tree is often there for a test.
func (r *Run) MarkExpiry(notice int) {
	r.Budgets["certificate_notice_days"] = int64(notice)
	for i := range r.Observations {
		r.Observations[i].Expiry = expiry(r.Observations[i].NotAfter, r.StartedAt, notice)
	}
	for i := range r.TLS {
		r.TLS[i].Expiry = expiry(r.TLS[i].NotAfter, r.StartedAt, notice)
	}
}
