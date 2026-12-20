// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// listedFields are the minimum elements of CERT-In for each kind of entry, in
// the order and with the names of its table. This is the only place that knows
// them, so another list needs a change only here.
//
// Source: CERT-In, Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM,
// version 2.0, 9 July 2025, table 9. Its element List, the list of all
// methods, is the file itself.
//
// A field without a value function cannot be seen in files: they do not say if
// a key is in use, or since when. For a field that does not apply, such as the
// mode of a hash, applies gives false.
var listedFields = map[string][]listedField{
	"algorithm": {
		{"Name", func(c component) bool { return c.Name != "" }, nil},
		{"Asset Type", always, nil},
		{"Primitive", func(c component) bool {
			return c.Crypto.Algorithm.Primitive != "" && c.Crypto.Algorithm.Primitive != "unknown"
		}, nil},
		{"Mode", func(c component) bool { return c.Crypto.Algorithm.Mode != "" }, func(c component) bool {
			return slices.Contains([]string{"block-cipher", "ae"}, c.Crypto.Algorithm.Primitive)
		}},
		{"Crypto Functions", func(c component) bool { return len(c.Crypto.Algorithm.Functions) != 0 }, nil},
		{"Classical security level", func(c component) bool { return c.Crypto.Algorithm.Classical != nil }, nil},
		{"OID", func(c component) bool { return c.Crypto.OID != "" }, nil},
	},
	"related-crypto-material": {
		{"Name", func(c component) bool { return c.Name != "" }, nil},
		{"Asset Type", always, nil},
		{"id", func(c component) bool { return c.Crypto.Material.ID != "" }, nil},
		{"state", nil, nil},
		{"size", func(c component) bool { return c.Crypto.Material.Size != 0 }, nil},
		{"Creation Date", nil, nil},
		{"Activation Date", nil, nil},
	},
	"protocol": {
		{"Name", func(c component) bool { return c.Name != "" }, nil},
		{"Asset Type", always, nil},
		{"Version", func(c component) bool { return c.Crypto.Protocol.Version != "" }, nil},
		{"Cipher Suites", func(c component) bool { return len(c.Crypto.Protocol.CipherSuites) != 0 }, nil},
		{"OID", func(c component) bool { return c.Crypto.OID != "" }, nil},
	},
	"certificate": {
		{"Name", func(c component) bool { return c.Name != "" }, nil},
		{"Asset Type", always, nil},
		{"Subject Name", func(c component) bool { return c.Crypto.Certificate.Subject != "" }, nil},
		{"Issuer Name", func(c component) bool { return c.Crypto.Certificate.Issuer != "" }, nil},
		{"Not Valid Before", func(c component) bool { return c.Crypto.Certificate.NotBefore != "" }, nil},
		{"Not Valid After", func(c component) bool { return c.Crypto.Certificate.NotAfter != "" }, nil},
		{"Signature Algorithm Reference", func(c component) bool { return c.Crypto.Certificate.related(relatedAlgorithm) }, nil},
		{"Subject Public Key Reference", func(c component) bool { return c.Crypto.Certificate.related(relatedPublicKey) }, nil},
		{"Certificate Format", func(c component) bool { return c.Crypto.Certificate.Format != "" }, nil},
		{"Certificate Extension", func(c component) bool { return c.Crypto.Certificate.Extension != "" }, nil},
	},
}

type listedField struct {
	name    string
	filled  func(component) bool
	applies func(component) bool
}

func always(component) bool { return true }

// Fields counts the fields of an inventory that a list asks for.
type Fields struct {
	Filled, Listed int
	Unseen         []string // Names of listed fields that no file can show.
	NamesLeftOut   bool     // There is a certificate without its names.
	ProtocolOID    bool     // There is a protocol, and no standard identifier for it.
}

// CountFields looks at a file made by Build.
func CountFields(data []byte) (Fields, error) {
	var doc bom
	if err := json.Unmarshal(data, &doc); err != nil {
		return Fields{}, err
	}
	var out Fields
	for _, entry := range doc.Components {
		if entry.Crypto == nil {
			continue // A library has no fields in this list.
		}
		entry.Crypto.fill()
		for _, field := range listedFields[entry.Crypto.AssetType] {
			if field.applies != nil && !field.applies(entry) {
				continue
			}
			out.Listed++
			switch {
			case field.filled == nil:
				if name := strings.ToLower(field.name); !slices.Contains(out.Unseen, name) {
					out.Unseen = append(out.Unseen, name)
				}
			case field.filled(entry):
				out.Filled++
			case field.name == "Subject Name":
				out.NamesLeftOut = true
			case field.name == "OID" && entry.Crypto.AssetType == "protocol":
				out.ProtocolOID = true
			}
		}
	}
	return out, nil
}

// Line says in one line what is filled, for the text report.
func (f Fields) Line() string {
	if f.Listed == 0 {
		return ""
	}
	line := fmt.Sprintf("Inventory file: %d of the %d fields that CERT-In lists for these entries are filled (guidelines version 2.0, table 9).", f.Filled, f.Listed)
	if len(f.Unseen) != 0 {
		line += " Files cannot show these of a key: " + strings.Join(f.Unseen, ", ") + "."
	}
	if f.ProtocolOID {
		line += " The OID of a protocol is left empty, because we know of no standard one."
	}
	if f.NamesLeftOut {
		line += " Names in certificates are left out; --certificate-names adds them."
	}
	return line
}
