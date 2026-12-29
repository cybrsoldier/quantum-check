// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"bytes"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const schemaBase = "http://cyclonedx.org/schema/"
const schemaName = "bom-1.7.schema.json"

//go:embed schema/*.json
var schemas embed.FS

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func detail(name, value string) property {
	return property{Name: "quantum-check:" + name, Value: value}
}

type component struct {
	Type       string            `json:"type"`
	Ref        string            `json:"bom-ref,omitempty"`
	Name       string            `json:"name"`
	Version    string            `json:"version,omitempty"`
	Hashes     []hash            `json:"hashes,omitempty"`
	Crypto     *cryptoProperties `json:"cryptoProperties,omitempty"`
	Evidence   *evidence         `json:"evidence,omitempty"`
	Properties []property        `json:"properties,omitempty"`
}

type hash struct {
	Algorithm string `json:"alg"`
	Content   string `json:"content"`
}

type evidence struct {
	Occurrences []occurrence `json:"occurrences"`
}

type occurrence struct {
	Location string `json:"location"`
	Line     int    `json:"line,omitempty"`
}

type cryptoProperties struct {
	AssetType   string                 `json:"assetType"`
	Algorithm   *algorithmProperties   `json:"algorithmProperties,omitempty"`
	Certificate *certificateProperties `json:"certificateProperties,omitempty"`
	Material    *materialProperties    `json:"relatedCryptoMaterialProperties,omitempty"`
	Protocol    *protocolProperties    `json:"protocolProperties,omitempty"`
	OID         string                 `json:"oid,omitempty"`
}

// fill gives every kind a value, so that nobody has to look for nil.
func (c *cryptoProperties) fill() {
	if c.Algorithm == nil {
		c.Algorithm = &algorithmProperties{}
	}
	if c.Certificate == nil {
		c.Certificate = &certificateProperties{}
	}
	if c.Material == nil {
		c.Material = &materialProperties{}
	}
	if c.Protocol == nil {
		c.Protocol = &protocolProperties{}
	}
}

type algorithmProperties struct {
	Primitive string   `json:"primitive,omitempty"`
	Parameter string   `json:"parameterSetIdentifier,omitempty"`
	Mode      string   `json:"mode,omitempty"`
	Padding   string   `json:"padding,omitempty"`
	Functions []string `json:"cryptoFunctions,omitempty"`
	Classical *int     `json:"classicalSecurityLevel,omitempty"`
	Quantum   *int     `json:"nistQuantumSecurityLevel,omitempty"`
}

type certificateProperties struct {
	Subject   string    `json:"subjectName,omitempty"`
	Issuer    string    `json:"issuerName,omitempty"`
	NotBefore string    `json:"notValidBefore,omitempty"`
	NotAfter  string    `json:"notValidAfter,omitempty"`
	Format    string    `json:"certificateFormat,omitempty"`
	Extension string    `json:"certificateFileExtension,omitempty"`
	Related   []related `json:"relatedCryptographicAssets,omitempty"`
}

// The kinds of related entries, as in the examples of CycloneDX.
const (
	relatedAlgorithm = "algorithm"
	relatedPublicKey = "publicKey"
)

type related struct {
	Type string `json:"type"`
	Ref  string `json:"ref"`
}

func (c *certificateProperties) related(kind string) bool {
	for _, entry := range c.Related {
		if entry.Type == kind {
			return true
		}
	}
	return false
}

type materialProperties struct {
	Type        string `json:"type"`
	ID          string `json:"id,omitempty"`
	Size        int    `json:"size,omitempty"`
	Format      string `json:"format,omitempty"`
	Fingerprint *hash  `json:"fingerprint,omitempty"`
}

type protocolProperties struct {
	Type         string        `json:"type"`
	Version      string        `json:"version,omitempty"`
	CipherSuites []cipherSuite `json:"cipherSuites,omitempty"`
}

type cipherSuite struct {
	Name   string   `json:"name"`
	Groups []string `json:"tlsGroups,omitempty"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type metadata struct {
	Timestamp string `json:"timestamp"`
	Tools     tools  `json:"tools"`
}

type tools struct {
	Components []component `json:"components"`
}

type bom struct {
	Schema       string       `json:"$schema"`
	Format       string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	Serial       string       `json:"serialNumber,omitempty"`
	Version      int          `json:"version"`
	Metadata     *metadata    `json:"metadata,omitempty"`
	Components   []component  `json:"components"`
	Dependencies []dependency `json:"dependencies,omitempty"`
	Properties   []property   `json:"properties"`
}

// serialNumber is made from the random identifier of the check, so saving one
// check twice gives the same file.
func serialNumber(id string) string {
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) != 16 {
		return ""
	}
	raw[6], raw[8] = raw[6]&0x0f|0x40, raw[8]&0x3f|0x80 // A random UUID, RFC 9562.
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", raw[:4], raw[4:6], raw[6:8], raw[8:10], raw[10:])
}

func level(value int) *int {
	if value == notStated {
		return nil
	}
	return &value
}

func sha256Hash(content string) *hash {
	if len(content) != 64 {
		return nil
	}
	return &hash{"SHA-256", content}
}

func componentFor(observation engine.Observation) (component, bool) {
	common := []property{
		detail("source", observation.Source), detail("kind", observation.Kind), detail("locator", observation.Locator),
		detail("purpose", observation.Purpose), detail("result", observation.Result),
	}
	if len(observation.Risks) != 0 {
		common = append(common, detail("risks", strings.Join(observation.Risks, ",")))
	}
	if observation.Through != "" {
		common = append(common, detail("through", observation.Through))
	}
	if observation.OneOfSeveral {
		common = append(common, detail("oneOfSeveral", "true"))
	}
	if len(observation.Callers) != 0 {
		var callers []string
		for _, caller := range observation.Callers {
			callers = append(callers, caller.Locator+":"+strconv.Itoa(caller.Line))
		}
		// One entry, because readers can refuse a name that is there twice.
		common = append(common, detail("callers", strings.Join(callers, ",")))
	}
	if observation.MoreCallers != 0 {
		common = append(common, detail("moreCallers", strconv.Itoa(observation.MoreCallers)))
	}
	if observation.RuleSource != "" {
		common = append(common, detail("ruleSource", observation.RuleSource))
	}
	if observation.Fingerprint != "" {
		common = append(common, detail("fingerprintSha256", observation.Fingerprint))
	}
	if observation.NotBefore != "" && observation.NotAfter != "" {
		common = append(common, detail("notBefore", observation.NotBefore), detail("notAfter", observation.NotAfter))
	}
	if observation.Line > 0 {
		common = append(common, detail("line", strconv.Itoa(observation.Line)))
	}
	var place *evidence
	if observation.Source != "tls" { // There the locator is the name of a profile.
		place = &evidence{[]occurrence{{observation.Locator, observation.Line}}}
	}
	if observation.Package != "" {
		part := component{Type: "library", Ref: observation.ID, Name: observation.Package, Properties: common, Evidence: place}
		part.Properties = append(part.Properties, detail("relation", observation.Relation))
		if observation.Version != "" {
			if observation.Source == "npm_lockfile" || observation.Relation == "included" {
				part.Version = observation.Version
			} else {
				part.Properties = append(part.Properties, detail("declaredVersion", observation.Version))
			}
		}
		return part, true
	}
	if engine.MethodNotNamed(observation) {
		return withoutMethod(observation, common, place), true
	}
	if observation.Algorithm == "" {
		return component{}, false
	}
	param := observation.Parameter
	if observation.Bits > 0 {
		common = append(common, detail("keyBits", strconv.Itoa(observation.Bits)))
		if param == "" {
			param = strconv.Itoa(observation.Bits)
		}
	}
	if len(observation.OfferedNames) != 0 {
		common = append(common, detail("offeredNames", strings.Join(observation.OfferedNames, ",")))
	}
	if observation.Variant != "" {
		common = append(common, detail("variant", observation.Variant))
	}
	part := component{Type: "cryptographic-asset", Ref: observation.ID, Name: engine.HMACName(observation.Algorithm, observation.Purpose), Properties: common, Evidence: place}
	switch {
	case observation.Source == "pem_certificate", observation.Source == "der_certificate":
		part.Crypto = &cryptoProperties{AssetType: "certificate", Certificate: &certificateProperties{
			Subject: observation.Subject, Issuer: observation.Issuer, NotBefore: observation.NotBefore, NotAfter: observation.NotAfter,
			Format: "X.509", Extension: observation.FileExtension,
		}}
		if print := sha256Hash(observation.Fingerprint); print != nil {
			// The fingerprint field of the standard leaves out the signature,
			// and so is not the one that other tools show.
			part.Hashes = []hash{*print}
		}
	case materialFormats[observation.Source] != "":
		part.Crypto = &cryptoProperties{AssetType: "related-crypto-material", Material: keyMaterial(observation)}
	case observation.Algorithm == "TLS", observation.Algorithm == "legacy TLS":
		part.Crypto = &cryptoProperties{AssetType: "protocol", Protocol: &protocolProperties{Type: "tls", Version: observation.ProtocolVersion}}
	case observation.Algorithm == "SSH":
		part.Crypto = &cryptoProperties{AssetType: "protocol", Protocol: &protocolProperties{Type: "ssh"}}
	default:
		primitive, strength := primitiveOf(observation), strengthOf(observation)
		part.Crypto = &cryptoProperties{AssetType: "algorithm", OID: oidOf(observation), Algorithm: &algorithmProperties{
			Primitive: primitive, Parameter: param, Mode: modeName(observation.Mode), Padding: observation.Padding,
			Functions: functionsOf(observation, primitive), Classical: level(strength.classical), Quantum: level(strength.quantum),
		}}
	}
	return part, true
}

// The names of entries whose method the code does not say.
const (
	unknownKey    = "key or certificate, method not in the code"
	unknownMethod = "method not in the code"
)

// withoutMethod is the entry of a call that does not say which method it
// uses. A person has to look there, so the list says where it is and why.
func withoutMethod(item engine.Observation, common []property, place *evidence) component {
	part := component{Type: "cryptographic-asset", Ref: item.ID, Name: unknownMethod, Evidence: place,
		Properties: append(common, detail("methodInCode", "false"), detail("reason", item.Reason))}
	if item.Purpose == engine.KeyLoading {
		part.Name = unknownKey
		part.Crypto = &cryptoProperties{AssetType: "related-crypto-material", Material: &materialProperties{Type: "unknown"}}
		return part
	}
	primitive := primitiveOf(item)
	part.Crypto = &cryptoProperties{AssetType: "algorithm", Algorithm: &algorithmProperties{Primitive: primitive, Functions: functionsOf(item, primitive)}}
	return part
}

// modeName is a mode as CycloneDX has it. One that is not in its list, such as
// kwp for wrapping a key, is another one there.
func modeName(mode string) string {
	switch mode {
	case "", "cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "unknown":
		return mode
	}
	return "other"
}

// The format of a key is certain from the way it was found.
var materialFormats = map[string]string{"pem_header": "PEM", "pem_public_key": "PEM", "der_header": "DER", "openssh_public": "OpenSSH", "pkcs12_header": "PKCS#12"}

func keyMaterial(item engine.Observation) *materialProperties {
	out := &materialProperties{Type: "private-key", Size: item.Bits, Format: materialFormats[item.Source]}
	switch item.Source {
	case "pem_public_key", "openssh_public":
		out.Type, out.ID, out.Fingerprint = "public-key", item.Fingerprint, sha256Hash(item.Fingerprint)
	case "pkcs12_header":
		out.Type = "other" // A box for keys and certificates. Nobody opened it.
	}
	return out
}

// certificateParts are the entries that belong to certificates: the method of
// each signature once, and the public key of each certificate. Property partOf
// tells them from findings.
type certificateParts struct {
	components []component
	signatures map[string]string
}

func (p *certificateParts) add(ref, signature string, key engine.Observation) []related {
	var out []related
	if method, known := signatureMethods[signature]; known {
		if p.signatures[signature] == "" {
			id := "signature-" + strings.ToLower(signature)
			p.signatures[signature] = id
			strength := strengthOf(engine.Observation{Algorithm: method.algorithm, Parameter: method.parameter, Purpose: "signature"})
			p.components = append(p.components, component{
				Type: "cryptographic-asset", Ref: id, Name: method.algorithm,
				Crypto: &cryptoProperties{AssetType: "algorithm", OID: method.oid, Algorithm: &algorithmProperties{
					Primitive: "signature", Padding: method.padding, Functions: []string{"sign", "verify"}, Parameter: method.parameter,
					Classical: level(strength.classical), Quantum: level(strength.quantum),
				}},
				Properties: []property{
					detail("source", "certificate_signature"), detail("kind", "OBSERVED"), detail("purpose", "signature"),
					detail("result", engine.Unknown), detail("signature", signature), detail("partOf", "certificate"),
				},
			})
		}
		out = append(out, related{relatedAlgorithm, p.signatures[signature]})
	}
	if key.KeyFingerprint != "" {
		id := ref + "-key"
		details := []property{
			detail("source", "certificate_key"), detail("kind", "OBSERVED"), detail("purpose", "key_material"),
			detail("result", key.Result), detail("fingerprintSha256", key.KeyFingerprint), detail("partOf", "certificate"),
		}
		if len(key.Risks) != 0 {
			details = append(details, detail("risks", strings.Join(key.Risks, ",")))
		}
		if key.Bits > 0 {
			details = append(details, detail("keyBits", strconv.Itoa(key.Bits)))
		}
		p.components = append(p.components, component{
			Type: "cryptographic-asset", Ref: id, Name: key.Algorithm, Properties: details,
			Crypto: &cryptoProperties{AssetType: "related-crypto-material", Material: &materialProperties{
				Type: "public-key", ID: key.KeyFingerprint, Size: key.Bits, Fingerprint: sha256Hash(key.KeyFingerprint),
			}},
		})
		out = append(out, related{relatedPublicKey, id})
	}
	return out
}

// chainParts are the certificates of the authorities above the ones of
// servers, each once. Property partOf tells them from findings.
type chainParts map[string]string

func (c chainParts) add(link engine.CertificateLink, parts *certificateParts) (string, *component) {
	if ref := c[link.Fingerprint]; ref != "" {
		return ref, nil
	}
	ref := fmt.Sprintf("authority-%06d", len(c)+1)
	c[link.Fingerprint] = ref
	out := component{
		Type: "cryptographic-asset", Ref: ref, Name: "TLS authority certificate",
		Crypto: &cryptoProperties{AssetType: "certificate", Certificate: &certificateProperties{
			Subject: link.Subject, Issuer: link.Issuer, NotBefore: link.NotBefore, NotAfter: link.NotAfter, Format: "X.509",
			Related: parts.add(ref, link.Signature, engine.Observation{
				Algorithm: link.Key, Bits: link.Bits, KeyFingerprint: link.KeyPrint, Result: engine.Unknown,
			}),
		}},
		Properties: []property{
			detail("sha256", link.Fingerprint), detail("key", link.Key), detail("keyBits", strconv.Itoa(link.Bits)),
			detail("signature", link.Signature), detail("partOf", "certificate"),
		},
	}
	if print := sha256Hash(link.Fingerprint); print != nil {
		out.Hashes = []hash{*print}
	}
	return ref, &out
}

// scopeOf says what the check did not read, so that a comparison can tell what
// is gone from what nobody looked for. Each list is one entry, because a reader
// can refuse a name that is there twice. The first one is always there.
func scopeOf(run *engine.Run) []property {
	scope := run.Scope()
	list := func(name string, places []string) property {
		text, _ := json.Marshal(append([]string{}, places...)) // Text cannot fail.
		return detail(name, string(text))
	}
	out := []property{list("notRead", scope.Files)}
	if len(scope.Folders) != 0 {
		out = append(out, list("foldersNotRead", scope.Folders))
	}
	if len(scope.Parts) != 0 {
		out = append(out, list("readInPart", scope.Parts))
	}
	if scope.ListedOnly {
		out = append(out, list("onlyTheseFiles", scope.Listed))
	}
	if scope.Stopped {
		out = append(out, detail("stoppedEarly", "true"))
	}
	if scope.CallsLeft {
		out = append(out, detail("callsLeftOut", "true"))
	}
	if scope.ListsLeft {
		out = append(out, detail("listsLeftOut", "true"))
	}
	if len(scope.Rules) != 0 {
		out = append(out, list("ruleFiles", scope.Rules))
	}
	return out
}

func Build(run *engine.Run) ([]byte, error) {
	doc := bom{
		Schema: schemaBase + schemaName, Format: "CycloneDX", SpecVersion: "1.7", Serial: serialNumber(run.ID), Version: 1,
		Metadata: &metadata{
			Timestamp: run.StartedAt.UTC().Format(time.RFC3339),
			Tools:     tools{[]component{{Type: "application", Name: "quantum-check", Version: run.Build}}},
		},
		Components: make([]component, 0),
		Properties: []property{
			detail("mode", run.Mode), detail("coverage", "scoped"),
			detail("selected", strconv.Itoa(run.Coverage.Selected)),
			detail("checked", strconv.Itoa(run.Coverage.Checked)),
			detail("coverageGaps", strconv.Itoa(len(run.Coverage.Skipped))),
			// Tells new code from a tool that has learned to see more.
			detail("rules", run.Rules),
		},
	}
	if run.Status(false) == 2 {
		doc.Properties[1] = detail("coverage", "partial")
	}
	doc.Properties = append(doc.Properties, scopeOf(run)...)
	tlsRefs := make(map[string]string)
	parts := certificateParts{signatures: map[string]string{}}
	named, open := 0, 0
	for _, entry := range run.Observations {
		if entry.Kind == engine.Named && !run.CountNames {
			named++ // A name in a list is no method in use, so it is no asset.
			continue
		}
		if engine.MethodNotNamed(entry) {
			open++
		}
		if item, ok := componentFor(entry); ok {
			if item.Crypto != nil && item.Crypto.Certificate != nil {
				item.Crypto.Certificate.Related = parts.add(item.Ref, entry.Signature, entry)
			}
			doc.Components = append(doc.Components, item)
			if entry.Source == "tls" {
				tlsRefs[entry.Locator] = item.Ref
			}
		}
	}
	if named != 0 {
		doc.Properties = append(doc.Properties, detail("namedOnly", strconv.Itoa(named)))
	}
	if open != 0 {
		doc.Properties = append(doc.Properties, detail("methodNotInCode", strconv.Itoa(open)))
	}
	authorities := chainParts{}
	for i, entry := range run.TLS {
		if entry.PeerStatus != "verified" && entry.PeerStatus != "unverified" {
			continue
		}
		ref := fmt.Sprintf("protocol-%06d", i+1)
		part := component{
			Type: "cryptographic-asset", Ref: ref, Name: "TLS",
			Crypto: &cryptoProperties{AssetType: "protocol", Protocol: &protocolProperties{
				Type: "tls", Version: strings.TrimPrefix(entry.Version, "TLS "),
			}},
			Properties: []property{detail("profile", entry.Profile), detail("peer", entry.PeerStatus)},
		}
		if entry.Cipher != "" {
			suite := cipherSuite{Name: entry.Cipher}
			if entry.Group != "" {
				suite.Groups = []string{entry.Group}
			}
			part.Crypto.Protocol.CipherSuites = []cipherSuite{suite}
		}
		depd := dependency{Ref: ref, DependsOn: make([]string, 0, 2)}
		if entry.Server != "" {
			part.Properties = append(part.Properties, detail("server", entry.Server))
		}
		if group := tlsRefs[strings.TrimSpace(entry.Server+" "+entry.Profile)]; group != "" {
			depd.DependsOn = append(depd.DependsOn, group)
		}
		if entry.Fingerprint != "" {
			cert := component{
				Type: "cryptographic-asset", Ref: fmt.Sprintf("certificate-%06d", i+1), Name: "TLS leaf certificate",
				Crypto: &cryptoProperties{AssetType: "certificate", Certificate: &certificateProperties{
					NotBefore: entry.NotBefore, NotAfter: entry.NotAfter, Format: "X.509",
				}},
				Properties: []property{
					detail("sha256", entry.Fingerprint), detail("key", entry.PublicKey),
					detail("keyBits", strconv.Itoa(entry.PublicKeyBits)), detail("signature", entry.Signature),
				},
			}
			if print := sha256Hash(entry.Fingerprint); print != nil {
				cert.Hashes = []hash{*print}
			}
			cert.Crypto.Certificate.Related = parts.add(cert.Ref, entry.Signature, engine.Observation{
				Algorithm: entry.PublicKey, Bits: entry.PublicKeyBits, KeyFingerprint: entry.KeyPrint, Result: engine.Unknown,
			})
			if len(entry.ServedChain) != 0 {
				cert.Crypto.Certificate.Subject, cert.Crypto.Certificate.Issuer = entry.ServedChain[0].Subject, entry.ServedChain[0].Issuer
			}
			doc.Components = append(doc.Components, cert)
			for i := 1; i < len(entry.VerifiedChain); i++ {
				ref, added := authorities.add(entry.VerifiedChain[i], &parts)
				if added != nil {
					doc.Components = append(doc.Components, *added)
				}
				depd.DependsOn = append(depd.DependsOn, ref)
			}
			depd.DependsOn = append(depd.DependsOn, cert.Ref)
		}
		doc.Components = append(doc.Components, part)
		if len(depd.DependsOn) > 0 {
			doc.Dependencies = append(doc.Dependencies, depd)
		}
	}

	if run.SSH != nil {
		part := component{
			Type: "cryptographic-asset", Ref: "protocol-ssh", Name: "SSH",
			Crypto:     &cryptoProperties{AssetType: "protocol", Protocol: &protocolProperties{Type: "ssh", Version: "2.0"}},
			Properties: []property{detail("server", run.SSH.Server), detail("software", run.SSH.Software)},
		}
		depd := dependency{Ref: part.Ref, DependsOn: make([]string, 0)}
		for _, entry := range run.Observations {
			if entry.Source == "ssh_server" && entry.Algorithm != "" {
				depd.DependsOn = append(depd.DependsOn, entry.ID)
			}
		}
		doc.Components, doc.Dependencies = append(doc.Components, part), append(doc.Dependencies, depd)
	}
	doc.Components = append(doc.Components, parts.components...)

	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	if err := Validate(data); err != nil {
		return nil, err
	}
	return data, nil
}

type sealedLoader struct{}

func (sealedLoader) Load(string) (any, error) {
	return nil, errors.New("schema reference is not embedded")
}

var compileSchema = sync.OnceValues(func() (*jsonschema.Schema, error) {
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(sealedLoader{})
	for _, filename := range []string{schemaName, "spdx.schema.json", "jsf-0.82.schema.json", "cryptography-defs.schema.json"} {
		content, err := schemas.ReadFile("schema/" + filename)
		if err != nil {
			return nil, err
		}
		document, err := jsonschema.UnmarshalJSON(bytes.NewReader(content))
		if err != nil {
			return nil, err
		}
		if err := compiler.AddResource(schemaBase+filename, document); err != nil {
			return nil, err
		}
	}
	return compiler.Compile(schemaBase + schemaName)
})

func Validate(data []byte) error {
	validator, err := compileSchema()
	if err != nil {
		return err
	}
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return err
	}
	if err := validator.Validate(document); err != nil {
		return err
	}

	var doc bom
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	if doc.SpecVersion != "1.7" || doc.Schema != schemaBase+schemaName {
		return errors.New("unexpected CycloneDX schema version")
	}
	refs := make(map[string]bool, len(doc.Components))
	for _, item := range doc.Components {
		if item.Ref == "" || refs[item.Ref] {
			return errors.New("missing or duplicate component reference")
		}
		refs[item.Ref] = true
	}
	for _, item := range doc.Components {
		if item.Crypto == nil || item.Crypto.Certificate == nil {
			continue
		}
		for _, entry := range item.Crypto.Certificate.Related {
			if !refs[entry.Ref] {
				return errors.New("related entry is absent from this document")
			}
		}
	}
	for _, relation := range doc.Dependencies {
		if !refs[relation.Ref] {
			return errors.New("dependency source is absent from this document")
		}
		for _, target := range relation.DependsOn {
			if !refs[target] {
				return errors.New("dependency target is absent from this document")
			}
		}
	}
	return nil
}

// Save publishes a fully written artifact without replacing an existing path.
func Save(path string, data []byte) error {
	var publisher Publisher
	return publisher.Save(path, bytes.NewReader(data))
}

// Publisher saves one CBOM at a time and tracks its unpublished temporary file.
// Its zero value is ready to use.
type Publisher struct {
	temporary atomic.Pointer[string]
}

// TakeTemporaryPathForExit moves removal of the temporary file to the caller.
// Call it only while forcing process exit. The published path is never returned.
func (p *Publisher) TakeTemporaryPathForExit() string {
	if temporary := p.temporary.Swap(nil); temporary != nil {
		return *temporary
	}
	return ""
}

// Save publishes a fully written artifact without replacing an existing path.
func (p *Publisher) Save(path string, content io.Reader) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".quantum-check-*.tmp")
	if err != nil {
		return err
	}
	temporary := file.Name()
	if !p.temporary.CompareAndSwap(nil, &temporary) {
		_ = file.Close()
		_ = os.Remove(temporary)
		return errors.New("CBOM publication already in progress")
	}
	defer func() {
		if p.temporary.CompareAndSwap(&temporary, nil) {
			_ = os.Remove(temporary)
		}
	}()
	defer file.Close()
	if _, err := io.Copy(file, content); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Link(temporary, path)
}
