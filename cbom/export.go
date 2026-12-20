// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"bytes"
	"embed"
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
	Ref        string            `json:"bom-ref"`
	Name       string            `json:"name"`
	Version    string            `json:"version,omitempty"`
	Crypto     *cryptoProperties `json:"cryptoProperties,omitempty"`
	Properties []property        `json:"properties,omitempty"`
}

type cryptoProperties struct {
	AssetType string               `json:"assetType"`
	Algorithm *algorithmProperties `json:"algorithmProperties,omitempty"`
	Protocol  *protocolProperties  `json:"protocolProperties,omitempty"`
}

type algorithmProperties struct {
	Primitive string `json:"primitive,omitempty"`
	Parameter string `json:"parameterSetIdentifier,omitempty"`
}

type protocolProperties struct {
	Type    string `json:"type"`
	Version string `json:"version,omitempty"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type bom struct {
	Schema       string       `json:"$schema"`
	Format       string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	Version      int          `json:"version"`
	Components   []component  `json:"components"`
	Dependencies []dependency `json:"dependencies,omitempty"`
	Properties   []property   `json:"properties"`
}

func componentFor(observation engine.Observation) (component, bool) {
	common := []property{
		detail("source", observation.Source), detail("kind", observation.Kind), detail("locator", observation.Locator),
		detail("purpose", observation.Purpose), detail("result", observation.Result),
	}
	if len(observation.Risks) != 0 {
		common = append(common, detail("risks", strings.Join(observation.Risks, ",")))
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
	if observation.Package != "" {
		part := component{Type: "library", Ref: observation.ID, Name: observation.Package, Properties: common}
		part.Properties = append(part.Properties, detail("relation", observation.Relation))
		if observation.Version != "" {
			if observation.Source == "npm_lockfile" {
				part.Version = observation.Version
			} else {
				part.Properties = append(part.Properties, detail("declaredVersion", observation.Version))
			}
		}
		return part, true
	}
	if observation.Algorithm == "" {
		return component{}, false
	}
	primitive := ""
	switch observation.Purpose {
	case "key_establishment":
		primitive = "key-agree"
		if observation.Algorithm == "ML-KEM" || observation.Algorithm == "Kyber" || observation.Algorithm == "NTRU Prime" {
			primitive = "kem"
		}
	case "mac":
		primitive = "mac"
	case "signature":
		switch observation.Algorithm {
		case "RSA", "ECC", "Ed25519", "DSA", "ML-DSA", "SLH-DSA", "Dilithium", "SPHINCS+":
			primitive = "signature"
		default:
			primitive = "hash"
		}
	case "unknown":
		if observation.Algorithm == "MD5" || observation.Algorithm == "SHA-1" {
			primitive = "hash"
		}
	}
	param := observation.Parameter
	if observation.Bits > 0 {
		common = append(common, detail("keyBits", strconv.Itoa(observation.Bits)))
		if param == "" {
			param = strconv.Itoa(observation.Bits)
		}
	}
	asset := &cryptoProperties{AssetType: "algorithm", Algorithm: &algorithmProperties{Primitive: primitive, Parameter: param}}
	switch observation.Source {
	case "pem_certificate", "der_certificate":
		asset = &cryptoProperties{AssetType: "certificate"}
	case "pem_header", "der_header", "pem_public_key", "openssh_public", "pkcs12_header":
		asset = &cryptoProperties{AssetType: "related-crypto-material"}
	}
	return component{
		Type: "cryptographic-asset", Ref: observation.ID, Name: observation.Algorithm, Properties: common,
		Crypto: asset,
	}, true
}

func Build(run *engine.Run) ([]byte, error) {
	doc := bom{
		Schema: schemaBase + schemaName, Format: "CycloneDX", SpecVersion: "1.7", Version: 1,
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
	tlsRefs := make(map[string]string)
	for _, entry := range run.Observations {
		if item, ok := componentFor(entry); ok {
			doc.Components = append(doc.Components, item)
			if entry.Source == "tls" {
				tlsRefs[entry.Locator] = item.Ref
			}
		}
	}
	for i, entry := range run.TLS {
		if entry.PeerStatus != "verified" {
			continue
		}
		ref := fmt.Sprintf("protocol-%06d", i+1)
		part := component{
			Type: "cryptographic-asset", Ref: ref, Name: "TLS",
			Crypto:     &cryptoProperties{AssetType: "protocol", Protocol: &protocolProperties{Type: "tls", Version: entry.Version}},
			Properties: []property{detail("profile", entry.Profile), detail("peer", entry.PeerStatus)},
		}
		depd := dependency{Ref: ref, DependsOn: make([]string, 0, 2)}
		if group := tlsRefs[entry.Profile]; group != "" {
			depd.DependsOn = append(depd.DependsOn, group)
		}
		if entry.Fingerprint != "" {
			cert := component{
				Type: "cryptographic-asset", Ref: fmt.Sprintf("certificate-%06d", i+1), Name: "TLS leaf certificate",
				Crypto: &cryptoProperties{AssetType: "certificate"},
				Properties: []property{
					detail("sha256", entry.Fingerprint), detail("key", entry.PublicKey),
					detail("keyBits", strconv.Itoa(entry.PublicKeyBits)), detail("signature", entry.Signature),
				},
			}
			doc.Components = append(doc.Components, cert)
			depd.DependsOn = append(depd.DependsOn, cert.Ref)
		}
		doc.Components = append(doc.Components, part)
		if len(depd.DependsOn) > 0 {
			doc.Dependencies = append(doc.Dependencies, depd)
		}
	}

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
