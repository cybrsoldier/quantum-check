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
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	Ready       = "ready"
	AtRisk      = "at_risk"
	Unknown     = "unknown"
	RuleVersion = "version-three.29"
)

// ErrStoppedByUser is the cancellation cause for an explicit interrupt.
var ErrStoppedByUser = errors.New("stopped by the user")

// NewMethodReason marks a finding of such a method whose library is certain.
const NewMethodReason = "post quantum method found by name; check on the running system that it is in use"

// StatefulReason is the same for LMS and XMSS, whose keys are used up.
const StatefulReason = "post quantum signature found by name; each signature uses up a part of the key, so check that the program that signs never uses a part twice"

// These reasons say what to do by themselves.
const (
	HybridSettingReason = "post quantum key exchange configured together with an older method, which is a good step; check on the running system that it is in use"

	// NoTLS13 is the start of a reason, for a setting that leaves TLS 1.3 out.
	NoTLS13 = "TLS 1.3 is not allowed here, and the post quantum key exchange needs it"

	DraftReason = "early draft of a post quantum method found by name; plan to move to the published standard"

	// HybridMethodReason marks a method that has ML-KEM and an older one in it.
	HybridMethodReason = "hybrid of ML-KEM and an older method found by name, which is a good step; check on the running system that it is in use"

	HybridReason = "possible hybrid: this file also uses ML-KEM or its draft, and both together is a good step; check that they work together"
)

// EncryptionReason marks a call that encrypts with a public key, or decrypts.
const EncryptionReason = "classical public key encryption in supported source syntax"

// EncryptionKey starts the reason of a finding that makes a key for encryption.
const EncryptionKey = "classical encryption key"

// OldGroupReason marks Diffie-Hellman with a group of RFC 5114, which NIST does
// not allow whatever its size. IKE has the same ones as its groups 22 to 24.
const OldGroupReason = "classical key agreement with a group of RFC 5114, which NIST does not allow any more, in supported source syntax"

// PairingReason marks a calculation on a curve that is made for pairings, as
// in the check of a short proof on a blockchain. There is no method that simply
// takes its place.
const PairingReason = "calculation on a classical elliptic curve, as in the check of a proof or a signature, in supported source syntax"

// SigningKeyReason marks a call that reads a key which is only for signatures.
const SigningKeyReason = "classical signing key loaded in supported source syntax"

// KeyLoading is the purpose of a call that reads a key and makes none.
const KeyLoading = "key_loading"

// Named is the kind of a method that a file names, as in a list of allowed
// methods, without a call that uses it. It is shown, and counts only when
// asked for.
const Named = "NAMED"

// NamedReason is the reason of such a finding.
const NamedReason = "method named here and not seen in use; check if it is allowed or chosen at runtime"

// Inventory is the kind of a method that a call uses and that is no finding to
// act on by its name alone, such as AES or SHA-256. It is there so that the
// list is full. It never counts.
const Inventory = "INVENTORY"

// InventoryReason is the reason of such a finding. It does not say that the
// use is safe, because a call does not show that.
const InventoryReason = "listed for a full inventory; its key size, its mode and how it is used are not judged"

// These are the reasons of a call that uses a method when the code does not say
// which one, or gives a name that is not known here. It is in the list so that a person can look there.
const (
	KeyReason       = "the key says which method this is, and the code does not; look at the keys that are used here"
	ChosenReason    = "the method is chosen while the program runs; look at where its name comes from"
	OtherNameReason = "the code gives a name that this version does not know; look up which method it is"
)

// HMACName is the full name of a method that is used in an HMAC, where a
// finding can name only the hash. Other methods, such as BLAKE2b with a key,
// are no HMAC and keep their name.
func HMACName(algorithm, purpose string) string {
	if purpose != "mac" {
		return algorithm
	}
	switch algorithm {
	case "MD2", "MD4", "MD5", "RIPEMD-160", "SM3", "Whirlpool":
		return "HMAC-" + algorithm
	}
	if strings.HasPrefix(algorithm, "SHA-") || strings.HasPrefix(algorithm, "SHA3-") {
		return "HMAC-" + algorithm
	}
	return algorithm
}

// MethodNotNamed says if a finding is such a call.
func MethodNotNamed(item Observation) bool { return item.Kind == Inventory && item.Algorithm == "" }

// Signs says if a finding is about signatures only.
func Signs(item Observation) bool {
	switch item.Parameter {
	case "rsa-pss", "ed25519", "ed448":
		return true
	}
	return item.Purpose == "signature" || item.Reason == SigningKeyReason
}

// Encrypts says if a classical key is there to encrypt.
func Encrypts(item Observation) bool {
	return item.Reason == EncryptionReason || strings.HasPrefix(item.Reason, EncryptionKey)
}

// NamesNewMethod says if a finding names a new method, so nobody has to find
// out what it is.
func NamesNewMethod(item Observation) bool {
	switch item.Reason {
	case NewMethodReason, StatefulReason, HybridSettingReason, HybridMethodReason:
		return true
	}
	return false
}

// Stateful says if this is a signature method of NIST SP 800-208. A part of its
// key that signs twice can let others forge signatures. LMS is also the name for
// HSS, and XMSS for its form with several trees.
func Stateful(algorithm string) bool { return algorithm == "LMS" || algorithm == "XMSS" }

// NewMethod says if this is a published post quantum standard (FIPS 203, 204
// and 205, and SP 800-208), or a TLS key exchange that uses one. Code that names it shows no
// risk, and no proof that it is in use either.
func NewMethod(algorithm string) bool {
	switch algorithm {
	case "ML-KEM", "ML-DSA", "SLH-DSA", "LMS", "XMSS", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024":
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

// A Caller is a place that calls the function with a finding in it.
type Caller struct {
	Locator string `json:"locator"`
	Line    int    `json:"line"`
}

type Observation struct {
	ID          string `json:"id"`
	Source      string `json:"source"`
	Kind        string `json:"kind"`
	Confidence  string `json:"confidence"`
	Purpose     string `json:"purpose"`
	Algorithm   string `json:"algorithm,omitempty"`
	Parameter   string `json:"parameter,omitempty"`
	Fingerprint string `json:"fingerprint_sha256,omitempty"`
	NotBefore   string `json:"not_before,omitempty"`
	NotAfter    string `json:"not_after,omitempty"`
	Expiry      string `json:"expiry,omitempty"`
	Signature   string `json:"certificate_signature,omitempty"`
	SelfSigned  bool   `json:"self_signed,omitempty"`
	Bits        int    `json:"key_bits,omitempty"`

	// More about the method, only when the code or the file says it.
	Variant         string `json:"variant,omitempty"` // Another method than the name alone says, such as SHA-384 or pre-hash.
	Mode            string `json:"mode,omitempty"`
	Padding         string `json:"padding,omitempty"` // As CycloneDX names it, so PSS is other.
	ProtocolVersion string `json:"protocol_version,omitempty"`

	// More about a certificate. The names are there only when asked for.
	KeyFingerprint string `json:"key_fingerprint_sha256,omitempty"`
	FileExtension  string `json:"file_extension,omitempty"`
	Subject        string `json:"certificate_subject,omitempty"`
	Issuer         string `json:"certificate_issuer,omitempty"`

	// How the server writes the methods, when a connection showed them.
	OfferedNames []string `json:"offered_names,omitempty"`

	Package    string    `json:"package,omitempty"`
	Version    string    `json:"package_version,omitempty"`
	Relation   string    `json:"dependency_relation,omitempty"`
	Locator    string    `json:"locator"`
	Line       int       `json:"line,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
	Result     string    `json:"result"`
	Risks      []string  `json:"risks,omitempty"` // weak_today, quantum or both, when the result is at_risk
	Reason     string    `json:"reason"`

	// Through is where the call of the library is, when a helper function in
	// another place is given the method here.
	Through string `json:"through,omitempty"`

	// Callers are the calls of a function of the project that lead to this
	// finding, and MoreCallers is how many had no room here.
	Callers     []Caller `json:"callers,omitempty"`
	MoreCallers int      `json:"more_callers,omitempty"`

	// OneOfSeveral says that the code chooses the method or its size while it
	// runs, from a branch or a table for example, and that this is one of them.
	OneOfSeveral bool `json:"one_of_several,omitempty"`

	// RuleSource names the rule file of a finding that no rule of Quantum Check
	// made, from --rules.
	RuleSource string `json:"rule_source,omitempty"`

	// Authority says that a certificate is for a certificate authority.
	Authority bool `json:"-"`

	// Choice is there while a file is read, for a finding whose method or size
	// the code chooses.
	Choice *Choice `json:"-"`

	// Certificate is the certificate itself, only for quantum-check p256.
	Certificate []byte `json:"-"`

	// What the finding needs and how it counts. A finding that does not count
	// stays in every report, so nothing is hidden.
	ReplaceWith   string `json:"replace_with,omitempty"`
	Fix           string `json:"fix,omitempty"`     // The name for quantum-check fix.
	Context       string `json:"context,omitempty"` // test, example or vendored
	Ignored       bool   `json:"ignored,omitempty"`
	IgnoredBy     string `json:"ignored_by,omitempty"` // comment, file, or code for a call that says so
	IgnoreReason  string `json:"ignore_reason,omitempty"`
	IgnoreUntil   string `json:"ignore_until,omitempty"`   // The last day of the mark. Without ignored it is over.
	IgnoreProblem string `json:"ignore_problem,omitempty"` // Why a mark does not hold, so that the finding counts.
	MatchKey      string `json:"match_key,omitempty"`

	// LineKey is the match key that the same line has when nobody knows what
	// the callers of its function give, or what the code chooses from.
	LineKey string `json:"line_key,omitempty"`
	New     *bool  `json:"new,omitempty"` // Set only when a baseline was given.
}

// A Choice is what is known of a finding whose value stands at another place.
type Choice struct {
	Plain         *Observation // What its line shows without the value, if that is something.
	Reason, Until string       // The mark that all lines with its value have.
}

type Coverage struct {
	Visited  int        `json:"visited"`
	Selected int        `json:"selected"`
	Checked  int        `json:"checked"`
	Excluded int        `json:"excluded"`
	Skipped  []Skip     `json:"skipped,omitempty"`
	NotRead  []Language `json:"not_read,omitempty"` // Source code among the excluded files, the most files first.

	// PartOnly are long files of sites where the part that was read shows no
	// setting. They count as excluded.
	PartOnly []string `json:"read_in_part,omitempty"`
}

// Language is a programming language that this version does not read.
type Language struct {
	Name  string `json:"language"`
	Files int    `json:"files"`
}

// NotReadWords names these languages, as in "12 Swift files and 1 Ruby file".
// It is empty when there are none.
func (c Coverage) NotReadWords() string {
	var words strings.Builder
	for i, language := range c.NotRead {
		switch {
		case i == 0:
		case i == len(c.NotRead)-1:
			words.WriteString(" and ")
		default:
			words.WriteString(", ")
		}
		fmt.Fprintf(&words, "%d %s file", language.Files, language.Name)
		if language.Files != 1 {
			words.WriteString("s")
		}
	}
	return words.String()
}

// WholeTree is the locator of a gap that stopped the whole check of a folder.
const WholeTree = "source tree"

// NothingToCheck is the reason of that gap when the folder has no file that
// can be checked.
const NothingToCheck = "no supported source, manifest, settings or public metadata inputs were checked"

type Skip struct {
	Locator string `json:"locator"`
	Reason  string `json:"reason"`
}

// The results of the test for newer browsers.
const (
	Works   = "works"
	MayFail = "may_fail"
)

// NewerBrowsers says if a website answers the longer first message of newer
// browsers. It is no finding about cryptography, and changes no exit code.
type NewerBrowsers struct {
	Result   string         `json:"result"` // works, may_fail or unknown
	Reason   string         `json:"reason"`
	Fix      string         `json:"fix,omitempty"` // The name of a guide.
	Attempts []FirstMessage `json:"attempts"`
}

// A FirstMessage is one connection of that test.
type FirstMessage struct {
	Profile string `json:"profile"` // newer-browser, or one that this server has answered before
	Bytes   int    `json:"first_message_bytes,omitempty"`
	Pieces  int    `json:"pieces"`
	Outcome string `json:"outcome"` // answered, silent, closed, refused, broken, unfinished or not_connected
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
	KeyPrint      string `json:"certificate_key_sha256,omitempty"`
	NotBefore     string `json:"certificate_not_before,omitempty"`
	NotAfter      string `json:"certificate_not_after,omitempty"`
	Expiry        string `json:"certificate_expiry,omitempty"`
	Result        string `json:"key_establishment_result"`
	Reason        string `json:"reason"`

	// A mail check looks at more than one server, and reports the key exchange
	// of one that could not prove its name, with the reason.
	Server     string `json:"server,omitempty"`
	PeerReason string `json:"peer_reason,omitempty"`

	// The certificates as the server sent them, its own first, and the chain
	// from it to a trusted root that this check could build.
	ServedChain   []CertificateLink `json:"certificate_chain_served,omitempty"`
	VerifiedChain []CertificateLink `json:"certificate_chain_verified,omitempty"`
	ChainNote     string            `json:"certificate_chain_note,omitempty"`
}

// CertificateLink is one certificate of a chain. The names are there only
// when asked for.
type CertificateLink struct {
	Authority   bool   `json:"authority,omitempty"` // It may sign other certificates.
	Key         string `json:"key"`
	Parameter   string `json:"parameter,omitempty"` // The curve.
	Bits        int    `json:"key_bits,omitempty"`
	Signature   string `json:"signature"`
	NotBefore   string `json:"not_before"`
	NotAfter    string `json:"not_after"`
	Fingerprint string `json:"sha256"`
	KeyPrint    string `json:"key_sha256"`
	Subject     string `json:"subject,omitempty"`
	Issuer      string `json:"issuer,omitempty"`
}

// SSHObservation is what an SSH server offers before anything is encrypted
// and before anyone signs in. The lists are in the order of the server.
type SSHObservation struct {
	Server       string   `json:"server"`
	Address      string   `json:"address,omitempty"`
	Software     string   `json:"software"`
	KeyExchanges []string `json:"key_exchanges"`
	HostKeys     []string `json:"host_keys"`
	Ciphers      []string `json:"ciphers"`
	MACs         []string `json:"macs"`
	Result       string   `json:"key_establishment_result"`
	Reason       string   `json:"reason"`
}

// LoginObservation is what a login system publishes about its signatures
// (OpenID Connect and OAuth). Nobody signs in for it.
type LoginObservation struct {
	Address   string         `json:"address"`
	Standard  string         `json:"standard,omitempty"` // openid or oauth: whose settings page it is
	Issuer    string         `json:"issuer,omitempty"`   // only when it differs from the address
	Contacted []LoginContact `json:"contacted"`
	Methods   []string       `json:"id_token_methods,omitempty"` // as the settings list them
	KeysRead  bool           `json:"keys_read"`
	Keys      []LoginKey     `json:"keys,omitempty"`
	NewMethod string         `json:"ml_dsa"` // offered, started, not_offered or unknown
	Result    string         `json:"signature_result"`
	Reason    string         `json:"reason"`
	Notes     []string       `json:"notes,omitempty"` // shown, and never counted
}

// LoginContact is one connection of a check of a login system.
type LoginContact struct {
	Page    string `json:"page"` // settings or keys
	Server  string `json:"server"`
	Address string `json:"address,omitempty"` // empty when no connection was made
}

// LoginKey is one key that a login system publishes. The key itself is not
// kept, only its thumbprint (RFC 7638), which tells if it was changed.
type LoginKey struct {
	Use        string `json:"use"` // signature or encryption
	Algorithm  string `json:"algorithm,omitempty"`
	Parameter  string `json:"parameter,omitempty"`
	Bits       int    `json:"key_bits,omitempty"`
	Method     string `json:"method,omitempty"` // the name that the key gives
	Thumbprint string `json:"thumbprint_sha256,omitempty"`
	// SecretShown says that the page has a value where the secret part of the
	// key would be.
	SecretShown bool `json:"secret_shown,omitempty"`
	// Count is set for entries that look the same and have no thumbprint.
	Count int `json:"count,omitempty"`
}

// WatchObservation is what quantum-check watch saw: the connections of one
// program, or what visitors of an address on this computer offer.
type WatchObservation struct {
	Program     string              `json:"program,omitempty"` // Its name without its arguments, which can hold a password.
	ExitCode    *int                `json:"program_exit_code,omitempty"`
	EndedBy     string              `json:"program_ended_by,omitempty"` // Such as "signal: killed", when it has no code.
	Stopped     bool                `json:"stopped,omitempty"`          // The person or --for ended it.
	Connections []WatchedConnection `json:"connections"`
}

// WatchedConnection stands for all connections to one server that look the
// same. The names are those of the first messages, which are not encrypted.
type WatchedConnection struct {
	Server    string   `json:"server,omitempty"`  // Its name and port.
	Visitor   string   `json:"visitor,omitempty"` // The kind of a visitor, and where it came from.
	Count     int      `json:"count"`
	Protocol  string   `json:"protocol"` // tls, ssh, http for one without encryption, or other
	Version   string   `json:"tls_version,omitempty"`
	Group     string   `json:"named_group,omitempty"`
	Cipher    string   `json:"cipher_suite,omitempty"`
	OffersNew *bool    `json:"offers_post_quantum,omitempty"` // Whether the program does. Empty when nobody knows.
	Offered   []string `json:"offered,omitempty"`             // Its key exchanges, in its own order.
	HelloSize int      `json:"first_message_bytes,omitempty"`
	Change    string   `json:"who_has_to_change,omitempty"` // program, server or both
	Result    string   `json:"key_establishment_result"`
	Reason    string   `json:"reason"`
}

// Who has to change, so that a connection gets the new key exchange.
const (
	ChangeProgram = "program"
	ChangeServer  = "server"
	ChangeBoth    = "both"
)

// ComputerObservation is what quantum-check computer saw: what the programs on
// this computer offer, the keys that this person uses with SSH, and the files
// with settings that were read.
type ComputerObservation struct {
	System     string            `json:"system"` // macOS, Linux, Windows or the name that Go has for it
	NotStarted bool              `json:"no_program_started,omitempty"`
	Programs   []ComputerProgram `json:"programs"`
	Keys       []ComputerKeys    `json:"ssh_keys"`
	Settings   []string          `json:"settings_read"`
}

// ComputerProgram is one program and what it offered when it was asked.
type ComputerProgram struct {
	Name      string   `json:"program"`
	Path      string   `json:"path"` // With ~ for the home folder.
	From      string   `json:"comes_from,omitempty"`
	Formula   string   `json:"homebrew_formula,omitempty"`
	LaterPath bool     `json:"not_first_in_path,omitempty"` // Another one with this name is found before it.
	Guide     string   `json:"guide,omitempty"`             // For programs in this language.
	Protocol  string   `json:"protocol"`                    // tls or ssh
	OffersNew *bool    `json:"offers_post_quantum,omitempty"`
	Offered   []string `json:"offered,omitempty"` // In its own order.
	Result    string   `json:"key_establishment_result"`
	Reason    string   `json:"reason"`
}

// Where a program on this computer comes from.
const (
	FromSystem   = "system"
	FromHomebrew = "homebrew"
)

// ComputerKeys are keys for SSH of the same kind in the same place.
type ComputerKeys struct {
	Place     string   `json:"place"`
	Algorithm string   `json:"algorithm"`
	Parameter string   `json:"parameter,omitempty"`
	Bits      int      `json:"key_bits,omitempty"`
	Count     int      `json:"count"`
	Names     []string `json:"names,omitempty"` // Only when asked for.
}

// The places of these keys.
const (
	KeysOwn     = "own keys"
	KeysAllowed = "keys that may sign in here"
	KeysServers = "known servers"
)

// How far a login system is with ML-DSA.
const (
	LoginOffered    = "offered"     // It is in the list for login tokens, and there is a key for it.
	LoginStarted    = "started"     // Only one of the two was seen.
	LoginNotOffered = "not_offered" // Neither.
)

type Run struct {
	SchemaVersion  string               `json:"schema_version"`
	ID             string               `json:"id"`
	Mode           string               `json:"mode"`
	Target         string               `json:"target"`
	Build          string               `json:"build"`
	Rules          string               `json:"rules"`
	SourceRevision string               `json:"source_revision,omitempty"`
	ScopeDigest    string               `json:"scope_digest,omitempty"`
	StartedAt      time.Time            `json:"started_at"`
	EndedAt        time.Time            `json:"ended_at"`
	Budgets        map[string]int64     `json:"budgets"`
	Profiles       []string             `json:"profiles,omitempty"`
	Coverage       Coverage             `json:"coverage"`
	Observations   []Observation        `json:"observations"`
	Gone           []Gone               `json:"gone,omitempty"` // Set only when a baseline was given.
	TLS            []TLSObservation     `json:"tls,omitempty"`
	Newer          *NewerBrowsers       `json:"newer_browsers,omitempty"`
	SSH            *SSHObservation      `json:"ssh,omitempty"`
	Login          *LoginObservation    `json:"login_system,omitempty"`
	Watch          *WatchObservation    `json:"watch,omitempty"`
	Computer       *ComputerObservation `json:"computer,omitempty"`
	Limitations    []string             `json:"limitations"`

	// OfficialDates is there only when it was asked for, from --dates.
	OfficialDates *OfficialDates `json:"official_dates,omitempty"`

	// Progress is there only when it was asked for, from --since.
	Progress *Progress `json:"progress,omitempty"`

	// Counted holds the contexts that count as ordinary code, from
	// --include-tests and --include-vendored.
	Counted []string `json:"counted_contexts,omitempty"`

	// ListedOnly says that the check was limited to a list of files, from
	// --only-files, and Listed has their locators.
	ListedOnly bool `json:"listed_files_only,omitempty"`

	// CallsLeft says that some calls of functions of the project were not
	// followed, so a finding can be without what its callers give.
	CallsLeft bool `json:"calls_left_out,omitempty"`

	// ListsLeft says that methods that are only named or only for the inventory
	// were left out, because of --max-findings.
	ListsLeft bool `json:"lists_left_out,omitempty"`

	// RuleFiles are the names of the files of --rules that were used.
	RuleFiles []string `json:"rule_files,omitempty"`

	Listed []string `json:"listed_files,omitempty"`

	// CountNames makes methods that are only named count, from --count-names.
	CountNames bool `json:"count_names,omitempty"`

	// CertificateNames asks a check of a server to keep the names in
	// certificates, from --certificate-names.
	CertificateNames bool `json:"-"`

	// TryNewer asks a check of a website to try the first message of newer
	// browsers too, which needs more connections.
	TryNewer bool `json:"-"`
}

// Progress says how many tasks of an earlier report are done now. A task is
// done when each of its places was looked at again, and is gone, repaired or
// no longer counted. A question is one that only a person can answer.
type Progress struct {
	Since        time.Time `json:"since"` // When the earlier check was made.
	Tasks        int       `json:"tasks"`
	Done         int       `json:"done"`
	PartlyDone   int       `json:"partly_done"`
	Open         int       `json:"still_open"`
	NotRechecked int       `json:"could_not_recheck"`
	Questions    int       `json:"questions"`
	Settled      int       `json:"questions_settled"`
}

// OfficialDates compares the findings with the dates of official rules, as they
// are on one day.
type OfficialDates struct {
	On        string         `json:"on"`
	Lists     []string       `json:"lists"`
	TextsRead string         `json:"texts_read_on"`
	Passed    int            `json:"findings_with_a_passed_date"` // Only those that can change the exit code.
	Rules     []OfficialRule `json:"rules"`
}

// OfficialRule is one rule that a finding or an open question is about. After
// is the last day before the state holds, and empty when the text names none.
type OfficialRule struct {
	Code      string   `json:"code"`
	Publisher string   `json:"publisher"`
	Name      string   `json:"name"`
	Part      string   `json:"part"`
	Link      string   `json:"link"`
	Says      string   `json:"says"`
	Goal      bool     `json:"goal,omitempty"` // The state is what should be true by then.
	Passed    bool     `json:"passed"`
	State     string   `json:"state,omitempty"`
	After     string   `json:"after,omitempty"`
	NextState string   `json:"next_state,omitempty"`
	NextAfter string   `json:"next_after,omitempty"`
	Findings  []string `json:"findings"`
	Places    []string `json:"places"`
	Open      int      `json:"open_questions,omitempty"`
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
	observation.Risks = Risks(observation)
	r.Observations = append(r.Observations, observation)
}

// Number gives the findings their numbers again, after some came or went.
func (r *Run) Number() {
	for i := range r.Observations {
		r.Observations[i].ID = fmt.Sprintf("observation-%06d", i+1)
	}
}

func (r *Run) Skip(locator, reason string) {
	r.Coverage.Skipped = append(r.Coverage.Skipped, Skip{Locator: locator, Reason: reason})
}

func (r *Run) Status(failOnRisk bool) int {
	if len(r.Coverage.Skipped) != 0 {
		return 2
	}
	for _, item := range r.Observations {
		if NamesNewMethod(item) || !r.Gates(item) {
			continue // Nothing is wrong, or it does not count.
		}
		if item.Result == Unknown && (item.Purpose != "dependency_inventory" || item.Version == "") {
			return 2
		}
	}
	if failOnRisk && r.AtRisk() {
		return 1
	}
	return 0
}

// AtRisk says if a finding at risk can change the exit code.
func (r *Run) AtRisk() bool {
	return slices.ContainsFunc(r.Observations, func(item Observation) bool { return item.Result == AtRisk && r.Gates(item) })
}

// Counts says if a finding counts as one in the code that is checked: it is
// not ignored, not a name alone, not there for the inventory only, and not in a test, example or copied library folder, unless
// those were asked for.
func (r *Run) Counts(item Observation) bool {
	if item.Ignored || item.Kind == Inventory || item.Kind == Named && !r.CountNames {
		return false
	}
	if item.Context == "" {
		return true
	}
	for _, context := range r.Counted {
		if context == item.Context {
			return true
		}
	}
	return false
}

// Gates says if a finding can change the exit code: it counts, and it is
// not in the baseline.
func (r *Run) Gates(item Observation) bool {
	return r.Counts(item) && (item.New == nil || *item.New)
}

var publicMaterial = map[string]bool{"pem_certificate": true, "der_certificate": true, "pem_public_key": true}

// MatchKey finds the same finding again in a later check, after lines moved
// or the tool was updated. It is a hash, so it shows no path. content stands
// for what is found: a digest of the line, or the fingerprint of a
// certificate or key.
func MatchKey(item Observation, path, content string) string {
	algorithm := item.Algorithm
	if (algorithm == "DSA" || algorithm == "X25519") && publicMaterial[item.Source] {
		algorithm = "unknown public key algorithm" // The name before 0.8.0, so that old baselines still match.
	}
	switch { // The names up to 0.10.0, and up to 0.11.0 for LMS and XMSS.
	case algorithm == "3DES" && item.Source == "go_source":
		algorithm = "DES"
	case NewMethod(algorithm) && publicMaterial[item.Source]:
		algorithm = "unknown public key algorithm"
		item.Parameter = ""
	}
	if name, _ := RareCurve(item.Parameter); name != "" {
		item.Parameter = "" // The names before 0.22.0.
		if item.Source == "ruby_source" {
			item.Parameter = strings.ToLower(name)
		}
	}
	digest := sha256.New()
	for _, part := range []string{"quantum-check/v1", item.Source, algorithm, item.Parameter, item.Package, path, content} {
		digest.Write([]byte(part))
		digest.Write([]byte{0})
	}
	return hex.EncodeToString(digest.Sum(nil))
}

// GivenBy makes the match key of a finding whose size or version of TLS the
// callers of a function give, or a table, a branch or another file. Another one
// is another finding, although its line stays the same.
func GivenBy(item Observation) string {
	if item.Bits == 0 && item.ProtocolVersion == "" {
		return item.MatchKey
	}
	text := "quantum-check/given\x00" + item.MatchKey + "\x00" + strconv.Itoa(item.Bits)
	if item.ProtocolVersion != "" {
		text += "\x00" + item.ProtocolVersion
	}
	digest := sha256.Sum256([]byte(text))
	return hex.EncodeToString(digest[:])
}

// Letters of every language, and what real folders have, such as My App,
// app/(shop)/[id] and routes/$user. Not here is what has a meaning in a web
// page, a table or a command of GitHub, or cannot be seen.
var safePath = regexp.MustCompile(`^[\p{L}\p{M}\p{N}_./@+()\[\]$ -]+$`)

// PlainPath says if a path has only characters that are safe in every report.
func PlainPath(path string) bool { return len(path) <= 240 && safePath.MatchString(path) }

// Locator keeps source names private by default. An explicit local display option
// exposes only conventional relative paths and still hides known sensitive names.
func Locator(path string, showPaths bool) string {
	if showPaths && PlainPath(path) && !SensitiveName(path) {
		return path
	}
	digest := sha256.Sum256([]byte(path))
	return "file-" + hex.EncodeToString(digest[:8])
}

// LocatorIn is the locator of a source file that a compiled program names. The
// file is not there, so a folder such as cmd/secret in its name hides nothing.
func LocatorIn(program, file string, showPaths bool) string {
	if showPaths && PlainPath(file) && !SensitiveName(program) {
		return file
	}
	return Locator(file, false)
}

var hiddenPath = regexp.MustCompile(`^file-[0-9a-f]{16}$`)

// HiddenLocator says if a locator stands for a name that is not shown.
func HiddenLocator(locator string) bool { return hiddenPath.MatchString(locator) }

// Endings of files that hold secrets, also in .env.local, .envs and key.pem.old
// but not in Media.Keyframes or App.Environment, and words that say so.
var (
	secretEnding = regexp.MustCompile(`(?:^|/)\.env|\.(?:env|pem|key|p12|pfx)s?(?:[^a-z]|$)|\.key(?:store|pair|tab|ring)$|\.npmrc`)
	secretWord   = regexp.MustCompile(`id_rsa|id_ed25519|secret|credential|private-key`)
	secretParts  = []string{".env", ".pem", ".key", ".p12", ".pfx", ".npmrc", "id_rsa", "id_ed25519", "secret", "credential", "private-key"}
	sourceEnding = regexp.MustCompile(`\.(?:[cm]?[jt]s|[jt]sx|py|java|kts?|cs|rs|go|c|cc|cpp|cxx|h|hh|hpp|hxx|mm?|php|sol|rb|rake|gemspec|swift|vue|svelte)$|(?:^|[/.])config\.ru$|(?:^|/)(?:rake|cap|fast|vagrant|guard|thor|danger)file$`)
	siteFolder   = regexp.MustCompile(`(?:^|/)(?:sites-enabled|sites-available|conf\.d)/[^/]*$`)
)

// SensitiveName says if a name suggests a secret. Source code that works with
// secrets, such as SecretKey.java or credentials/store.go, is code like any
// other. Names of servers can end with .ru, .rs or .cc too, so .ru is code only
// in config.ru, and no file with the settings of a site is code. The name of a
// folder can end with a slash.
func SensitiveName(path string) bool {
	path = strings.ToLower(path)
	if !slices.ContainsFunc(secretParts, func(part string) bool { return strings.Contains(path, part) }) {
		return false // Most names, and quicker than the patterns.
	}
	return secretEnding.MatchString(path) || secretWord.MatchString(path) && (!sourceEnding.MatchString(path) || siteFolder.MatchString(path))
}

// MayHoldCode says if a folder with a sensitive name can have source code to
// read, as com/acme/credentials does. A folder such as .env never has.
func MayHoldCode(folder string) bool { return !secretEnding.MatchString(strings.ToLower(folder)) }
