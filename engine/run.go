// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	Ready       = "ready"
	AtRisk      = "at_risk"
	Unknown     = "unknown"
	RuleVersion = "version-three.9"
)

// ErrStoppedByUser is the cancellation cause for an explicit interrupt.
var ErrStoppedByUser = errors.New("stopped by the user")

// NewMethodReason marks a finding of such a method whose library is certain.
const NewMethodReason = "post quantum method found by name; check on the running system that it is in use"

// These reasons say what to do by themselves.
const (
	HybridSettingReason = "post quantum key exchange configured together with an older method, which is a good step; check on the running system that it is in use"

	DraftReason  = "early draft of a post quantum method found by name; plan to move to the published standard"
	HybridReason = "possible hybrid: this file also uses ML-KEM or its draft, and both together is a good step; check that they work together"
)

// NamesNewMethod says if a finding names a new method, so nobody has to find
// out what it is.
func NamesNewMethod(item Observation) bool {
	return item.Reason == NewMethodReason || item.Reason == HybridSettingReason
}

// NewMethod says if this is a published post quantum standard (FIPS 203, 204
// and 205), or a TLS key exchange that uses one. Code that names it shows no
// risk, and no proof that it is in use either.
func NewMethod(algorithm string) bool {
	switch algorithm {
	case "ML-KEM", "ML-DSA", "SLH-DSA", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024":
		return true
	}
	return false
}

// InterruptionReason preserves existing deadline wording for all other causes.
func InterruptionReason(ctx context.Context, fallback string) string {
	if errors.Is(context.Cause(ctx), ErrStoppedByUser) {
		return ErrStoppedByUser.Error()
	}
	return fallback
}

type Observation struct {
	ID          string    `json:"id"`
	Source      string    `json:"source"`
	Kind        string    `json:"kind"`
	Confidence  string    `json:"confidence"`
	Purpose     string    `json:"purpose"`
	Algorithm   string    `json:"algorithm,omitempty"`
	Parameter   string    `json:"parameter,omitempty"`
	Fingerprint string    `json:"fingerprint_sha256,omitempty"`
	NotBefore   string    `json:"not_before,omitempty"`
	NotAfter    string    `json:"not_after,omitempty"`
	Expiry      string    `json:"expiry,omitempty"`
	Signature   string    `json:"certificate_signature,omitempty"`
	SelfSigned  bool      `json:"self_signed,omitempty"`
	Bits        int       `json:"key_bits,omitempty"`
	Package     string    `json:"package,omitempty"`
	Version     string    `json:"package_version,omitempty"`
	Relation    string    `json:"dependency_relation,omitempty"`
	Locator     string    `json:"locator"`
	Line        int       `json:"line,omitempty"`
	ObservedAt  time.Time `json:"observed_at"`
	Result      string    `json:"result"`
	Reason      string    `json:"reason"`
}

type Coverage struct {
	Visited  int    `json:"visited"`
	Selected int    `json:"selected"`
	Checked  int    `json:"checked"`
	Excluded int    `json:"excluded"`
	Skipped  []Skip `json:"skipped,omitempty"`
}

type Skip struct {
	Locator string `json:"locator"`
	Reason  string `json:"reason"`
}

type TLSObservation struct {
	Profile       string `json:"profile"`
	PeerStatus    string `json:"peer_status"`
	AddressFamily string `json:"address_family,omitempty"`
	Address       string `json:"address,omitempty"`
	Version       string `json:"tls_version,omitempty"`
	NamedGroup    uint16 `json:"named_group_id,omitempty"`
	Group         string `json:"named_group,omitempty"`
	Cipher        string `json:"cipher_suite,omitempty"`
	ALPN          string `json:"alpn,omitempty"`
	PublicKey     string `json:"certificate_key,omitempty"`
	PublicKeyBits int    `json:"certificate_key_bits,omitempty"`
	Signature     string `json:"certificate_signature,omitempty"`
	Fingerprint   string `json:"certificate_sha256,omitempty"`
	NotAfter      string `json:"certificate_not_after,omitempty"`
	Expiry        string `json:"certificate_expiry,omitempty"`
	Result        string `json:"key_establishment_result"`
	Reason        string `json:"reason"`
}

type Run struct {
	SchemaVersion  string           `json:"schema_version"`
	ID             string           `json:"id"`
	Mode           string           `json:"mode"`
	Target         string           `json:"target"`
	Build          string           `json:"build"`
	Rules          string           `json:"rules"`
	SourceRevision string           `json:"source_revision,omitempty"`
	ScopeDigest    string           `json:"scope_digest,omitempty"`
	StartedAt      time.Time        `json:"started_at"`
	EndedAt        time.Time        `json:"ended_at"`
	Budgets        map[string]int64 `json:"budgets"`
	Profiles       []string         `json:"profiles,omitempty"`
	Coverage       Coverage         `json:"coverage"`
	Observations   []Observation    `json:"observations"`
	TLS            []TLSObservation `json:"tls,omitempty"`
	Limitations    []string         `json:"limitations"`
}

func NewRun(mode, target, build string) *Run {
	var id [16]byte
	rand.Read(id[:])
	return &Run{
		SchemaVersion: "1", ID: hex.EncodeToString(id[:]), Mode: mode, Target: target,
		Build: build, Rules: RuleVersion, StartedAt: time.Now().UTC(),
		Budgets: make(map[string]int64), Observations: make([]Observation, 0),
	}
}

func (r *Run) Add(observation Observation) {
	observation.ID = fmt.Sprintf("observation-%06d", len(r.Observations)+1)
	observation.ObservedAt = time.Now().UTC()
	r.Observations = append(r.Observations, observation)
}

func (r *Run) Skip(locator, reason string) {
	r.Coverage.Skipped = append(r.Coverage.Skipped, Skip{Locator: locator, Reason: reason})
}

func (r *Run) Status(failOnRisk bool) int {
	if len(r.Coverage.Skipped) != 0 {
		return 2
	}
	for _, item := range r.Observations {
		if NamesNewMethod(item) {
			continue // Nothing is wrong.
		}
		if item.Result == Unknown && (item.Purpose != "dependency_inventory" || item.Version == "") {
			return 2
		}
	}
	if failOnRisk {
		for _, item := range r.Observations {
			if item.Result == AtRisk {
				return 1
			}
		}
	}
	return 0
}

var safePath = regexp.MustCompile(`^[A-Za-z0-9_./@-]+$`)

// Locator keeps source names private by default. An explicit local display option
// exposes only conventional relative paths and still hides known sensitive names.
func Locator(path string, showPaths bool) string {
	if showPaths && safePath.MatchString(path) && len(path) <= 240 && !SensitiveName(path) {
		return path
	}
	digest := sha256.Sum256([]byte(path))
	return "file-" + hex.EncodeToString(digest[:8])
}

func SensitiveName(path string) bool {
	for _, part := range strings.Split(strings.ToLower(path), "/") {
		for _, marker := range []string{".env", ".pem", ".key", ".p12", ".pfx", ".npmrc", "id_rsa", "id_ed25519", "secret", "credential", "private-key"} {
			if strings.Contains(part, marker) {
				return true
			}
		}
	}
	return false
}
