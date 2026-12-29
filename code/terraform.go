// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"sort"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

const terraformGap = "Terraform syntax could not be fully parsed"

// terraformInput says if a file is Terraform or OpenTofu, in its own syntax or
// in JSON.
func terraformInput(name string) (found, inJSON bool) {
	name = strings.ToLower(name)
	inJSON = strings.HasSuffix(name, ".tf.json") || strings.HasSuffix(name, ".tofu.json")
	return inJSON || strings.HasSuffix(name, ".tf") || strings.HasSuffix(name, ".tofu"), inJSON
}

// A terraformValue is one setting of a resource. Only plain text, a number and
// a list of them are kept. Everything else is computed.
type terraformValue struct {
	path     string // The blocks and the name, as viewer_certificate.minimum_protocol_version.
	block    int    // The block it is in, to tell its neighbours.
	line     int
	texts    []string
	computed bool
}

func (v terraformValue) text() string {
	if v.computed || len(v.texts) != 1 {
		return ""
	}
	return v.texts[0]
}

type terraformResource struct {
	kind   string
	line   int
	values []terraformValue
	beside map[string]terraformValue // The settings of the block that is judged, by name.
}

// settingName is the last part of a path.
func settingName(path string) string { return path[strings.LastIndexByte(path, '.')+1:] }

// A terraformRule reads one setting. The resource is there for its neighbours.
type terraformRule func(*parseWork, *terraformResource, terraformValue) []configuredFinding

// byText is for a setting that is plain text. Otherwise it is unknown.
func byText(computed []configuredFinding, read func(string) []configuredFinding) terraformRule {
	return func(_ *parseWork, _ *terraformResource, value terraformValue) []configuredFinding {
		if value.computed {
			return computed
		}
		return read(value.text())
	}
}

func policyRule(service string) terraformRule {
	return byText(unknownTLS(configuredElsewhere), func(name string) []configuredFinding { return policyFindings(service, name) })
}

var minimumRule = byText(unknownTLS(configuredElsewhere), minimumTLS)

func cipherListRule(work *parseWork, _ *terraformResource, value terraformValue) []configuredFinding {
	return fromDirective(work, "ssl_ciphers", strings.Join(value.texts, ":"))
}

// awsKeyRule reads a key spec, with the use when the resource says it.
func awsKeyRule(_ *parseWork, resource *terraformResource, value terraformValue) []configuredFinding {
	if value.computed {
		return unknownKey("", configuredElsewhere)
	}
	use := ""
	if usage, found := resource.beside["key_usage"]; found {
		use = map[string]string{"SIGN_VERIFY": "signature", "KEY_AGREEMENT": "key_establishment", "ENCRYPT_DECRYPT": "encryption"}[usage.text()]
	}
	return awsKey(value.text(), use)
}

// azureKeyRule reads key_type, with key_size or curve beside it.
func azureKeyRule(_ *parseWork, resource *terraformResource, value terraformValue) []configuredFinding {
	if value.computed {
		return unknownKey("", configuredElsewhere)
	}
	size := resource.beside["key_size"]
	switch value.text() {
	case "RSA", "RSA-HSM":
		return configuredClassical("RSA", "", keySize(size.text()), "")
	case "EC", "EC-HSM":
		if curve, found := resource.beside["curve"]; found && !curve.computed {
			return keyOfCurve(curve.text(), "")
		}
		return configuredClassical("ECC", "", 0, "")
	case "oct", "oct-HSM":
		return nil
	}
	return unknownKey("", configuredNewName)
}

// tlsKeyRule reads tls_private_key, whose key stays in the state file.
func tlsKeyRule(_ *parseWork, resource *terraformResource, value terraformValue) []configuredFinding {
	if value.computed {
		return unknownKey("", configuredElsewhere)
	}
	switch value.text() {
	case "RSA":
		size := resource.beside["rsa_bits"]
		return configuredClassical("RSA", "", keySize(size.text()), "")
	case "ECDSA":
		if curve, found := resource.beside["ecdsa_curve"]; found && !curve.computed {
			return keyOfCurve(curve.text(), "")
		}
		return configuredClassical("ECC", "", 0, "")
	case "ED25519":
		return configuredClassical("Ed25519", "", 0, "signature")
	}
	return unknownKey("", configuredNewName)
}

// googlePolicyRule reads the oldest version of an SSL policy. The profiles
// RESTRICTED and FIPS_202205 have no cipher for a version before TLS 1.2, and
// COMPATIBLE has one with triple DES.
//
//	https://docs.cloud.google.com/load-balancing/docs/ssl-policies-concepts (20 December 2026)
func googlePolicyRule(_ *parseWork, resource *terraformResource, value terraformValue) []configuredFinding {
	if value.computed {
		return unknownTLS(configuredElsewhere)
	}
	version := tlsVersion(value.text())
	profile := resource.beside["profile"]
	if name := profile.text(); (name == "RESTRICTED" || name == "FIPS_202205") && (version == "1.0" || version == "1.1") {
		version = "1.2"
	}
	if version == "" {
		return unknownTLS(configuredNewName)
	}
	return lowestTLS(version)
}

// The classic load balancer has a list of names that are on or off, such as
// Protocol-TLSv1, or takes them from a policy.
func classicPolicyRule(work *parseWork, resource *terraformResource, value terraformValue) []configuredFinding {
	setting := resource.beside["value"]
	name := value.text()
	switch {
	case name == "Reference-Security-Policy":
		if setting.computed {
			return unknownTLS(configuredElsewhere)
		}
		return policyFindings("elb", setting.text())
	case setting.text() != "true":
		return nil
	case strings.HasPrefix(name, "Protocol-"):
		// This kind of load balancer has no TLS 1.3.
		if version := name[len("Protocol-"):]; tlsVersion(version) != "" {
			return newestTLS(version)
		}
		return unknownTLS(configuredNewName)
	}
	return fromDirective(work, "ssl_ciphers", name)
}

// terraformRules are the settings that are read: the resource, a colon and the
// path of the setting. The names are from the documents of the providers for
// AWS, Azure, Google Cloud and TLS at registry.terraform.io (20 December 2026).
var terraformRules = func() map[string]terraformRule {
	rules := map[string]terraformRule{
		"aws_kms_key:customer_master_key_spec":                                               awsKeyRule,
		"aws_kms_external_key:key_spec":                                                      awsKeyRule,
		"aws_acm_certificate:key_algorithm":                                                  byText(unknownKey("", configuredElsewhere), func(name string) []configuredFinding { return awsKey(name, "") }),
		"aws_acmpca_certificate_authority:certificate_authority_configuration.key_algorithm": byText(unknownKey("", configuredElsewhere), func(name string) []configuredFinding { return awsKey(name, "signature") }),
		"aws_key_pair:public_key":                                                            byText(nil, openSSHKey),
		"aws_cloudfront_distribution:viewer_certificate.minimum_protocol_version":            policyRule("cloudfront"),
		"aws_cloudfront_distribution:origin.custom_origin_config.origin_ssl_protocols": func(_ *parseWork, _ *terraformResource, value terraformValue) []configuredFinding {
			if value.computed {
				return unknownTLS(configuredElsewhere)
			}
			// The list has no name for TLS 1.3, which is always allowed there.
			//	https://aws.amazon.com/about-aws/whats-new/2025/11/amazon-cloudfront-tls13-origin (30 December 2026)
			return oldestTLS(value.texts)
		},
		"aws_api_gateway_domain_name:security_policy":                              policyRule("apigateway"),
		"aws_apigatewayv2_domain_name:domain_name_configuration.security_policy":   policyRule("apigateway"),
		"aws_opensearch_domain:domain_endpoint_options.tls_security_policy":        policyRule("opensearch"),
		"aws_elasticsearch_domain:domain_endpoint_options.tls_security_policy":     policyRule("opensearch"),
		"aws_load_balancer_policy:policy_attribute.name":                           classicPolicyRule,
		"aws_lb_ssl_negotiation_policy:attribute.name":                             classicPolicyRule,
		"azurerm_key_vault_key:key_type":                                           azureKeyRule,
		"azurerm_key_vault_managed_hardware_security_module_key:key_type":          azureKeyRule,
		"azurerm_key_vault_certificate:certificate_policy.key_properties.key_type": azureKeyRule,
		"google_kms_crypto_key:version_template.algorithm":                         byText(unknownKey("", configuredElsewhere), googleKey),
		"google_privateca_certificate_authority:key_spec.algorithm":                byText(unknownKey("", configuredElsewhere), googleKey),
		"google_service_account_key:key_algorithm": byText(unknownKey("RSA", configuredElsewhere), func(name string) []configuredFinding {
			if bits, found := strings.CutPrefix(name, "KEY_ALG_RSA_"); found {
				return configuredClassical("RSA", "", keySize(bits), "signature")
			}
			return unknownKey("RSA", configuredNewName)
		}),
		"tls_private_key:algorithm": tlsKeyRule,
	}
	for _, name := range []string{"aws_lb_listener", "aws_alb_listener"} {
		rules[name+":ssl_policy"] = policyRule("elb")
	}
	for _, name := range []string{"google_compute_ssl_policy", "google_compute_region_ssl_policy"} {
		rules[name+":min_tls_version"] = googlePolicyRule
		rules[name+":profile"] = byText(nil, func(name string) []configuredFinding {
			if name != "COMPATIBLE" {
				return nil
			}
			return []configuredFinding{{sourceRule: atRisk("3DES", "", "protocol_configuration", "the profile allows ciphers with 3DES"+configuredUnseen)}}
		})
		rules[name+":custom_features"] = cipherListRule
		rules[name+":post_quantum_key_exchange"] = byText(nil, func(mode string) []configuredFinding {
			if mode != "ENABLED" {
				return nil
			}
			return []configuredFinding{hybridFinding("X25519MLKEM768")}
		})
	}
	for _, block := range []string{"ssl_policy.", "ssl_profile.ssl_policy."} {
		rules["azurerm_application_gateway:"+block+"policy_name"] = policyRule("appgateway")
		rules["azurerm_application_gateway:"+block+"min_protocol_version"] = minimumRule
		rules["azurerm_application_gateway:"+block+"cipher_suites"] = cipherListRule
	}
	return rules
}()

// azureMinimums are in many resources of Azure, such as a storage account, a
// database and a web app, at different depths.
var azureMinimums = wordSet("min_tls_version minimum_tls_version scm_minimum_tls_version minimal_tls_version ssl_minimal_tls_version_enforced")

// terraformResources are the kinds of resources with a rule. The values of any
// other are not kept.
var terraformResources = func() map[string]bool {
	kinds := map[string]bool{}
	for rule := range terraformRules {
		kind, _, _ := strings.Cut(rule, ":")
		kinds[kind] = true
	}
	return kinds
}()

func (r *terraformResource) rule(value terraformValue) terraformRule {
	if rule := terraformRules[r.kind+":"+value.path]; rule != nil {
		return rule
	}
	if strings.HasPrefix(r.kind, "azurerm_") && azureMinimums[settingName(value.path)] {
		return minimumRule
	}
	return nil
}

// What a resource leaves out is set by the provider.
func (r *terraformResource) left() []configuredFinding {
	set := map[string]string{}
	for _, value := range r.values {
		set[value.path] = value.text()
	}
	switch r.kind {
	case "aws_lb_listener", "aws_alb_listener":
		if _, found := set["ssl_policy"]; !found && (set["protocol"] == "HTTPS" || set["protocol"] == "TLS") {
			return unknownTLS("no security policy is set, so the default of AWS applies, which can allow TLS 1.0")
		}
	case "google_compute_ssl_policy", "google_compute_region_ssl_policy":
		if _, found := set["min_tls_version"]; !found && set["profile"] != "RESTRICTED" && set["profile"] != "FIPS_202205" {
			return unknownTLS("no oldest version is set, so the default of Google Cloud applies, which can allow TLS 1.0")
		}
	}
	return nil
}

// terraformNeighbours are kept beside the settings that have a rule.
var terraformNeighbours = wordSet("key_usage key_size curve rsa_bits ecdsa_curve value profile protocol")

func (r *terraformResource) keep(value terraformValue) {
	if r.rule(value) != nil || terraformNeighbours[settingName(value.path)] {
		r.values = append(r.values, value)
	}
}

// terraformFindings judges each resource when it ends.
type terraformFindings struct {
	work     *parseWork
	items    []engine.Observation
	limit    int
	overflow bool
}

func (f *terraformFindings) judge(resource *terraformResource) {
	if resource == nil || !terraformResources[resource.kind] && !strings.HasPrefix(resource.kind, "azurerm_") {
		return
	}
	add := func(found []configuredFinding, line int) {
		for _, one := range found {
			if len(f.items) == f.limit {
				f.overflow = true
				return
			}
			f.items = append(f.items, one.observation("terraform", line))
		}
	}
	blocks := map[int]map[string]terraformValue{}
	for _, value := range resource.values {
		if blocks[value.block] == nil {
			blocks[value.block] = map[string]terraformValue{}
		}
		blocks[value.block][settingName(value.path)] = value
	}
	for _, value := range resource.values {
		if !f.work.more() || f.overflow {
			return
		}
		if rule := resource.rule(value); rule != nil {
			resource.beside = blocks[value.block]
			add(rule(f.work, resource, value), value.line)
		}
	}
	add(resource.left(), resource.line)
}

func scanTerraformContext(ctx context.Context, content []byte, limit int) ([]engine.Observation, bool, string) {
	reader := terraformReader{text: bytes.TrimPrefix(content, []byte(settingsBOM)), line: 1, work: &parseWork{ctx: ctx}}
	findings := terraformFindings{work: reader.work, limit: limit}
	whole := reader.read(&findings)
	// A resource is judged by block, and the report goes by line.
	sort.SliceStable(findings.items, func(i, j int) bool { return findings.items[i].Line < findings.items[j].Line })
	switch {
	case ctx.Err() != nil:
		return findings.items, findings.overflow, sourceDeadlineGap
	case !whole && !findings.overflow:
		return findings.items, false, terraformGap
	}
	return findings.items, findings.overflow, ""
}

// terraformReader reads the tokens of HCL. A string keeps its text only when
// it has no template and no escape.
type terraformReader struct {
	text     []byte
	pos      int
	line     int
	work     *parseWork
	comments [][2]int // Where the comments are, when someone asks.
	noting   bool
	broken   bool
	ahead    *terraformToken
}

type terraformToken struct {
	kind  byte // wordToken, stringToken, lineToken, a sign, or zero at the end.
	text  string
	plain bool // The text is all of the string.
	line  int
}

func terraformWord(c byte) bool {
	return c == '_' || c == '-' || c >= 0x80 || c >= '0' && c <= '9' || asciiLetter(c)
}

func (r *terraformReader) note(start int) {
	if r.noting {
		r.comments = append(r.comments, [2]int{start, r.pos})
	}
}

func (r *terraformReader) toLineEnd() {
	if end := bytes.IndexByte(r.text[r.pos:], '\n'); end >= 0 {
		r.pos += end
	} else {
		r.pos = len(r.text)
	}
}

func (r *terraformReader) peek() terraformToken {
	if r.ahead == nil {
		token := r.scan()
		r.ahead = &token
	}
	return *r.ahead
}

func (r *terraformReader) next() terraformToken {
	token := r.peek()
	r.ahead = nil
	return token
}

func (r *terraformReader) scan() terraformToken {
	for r.pos < len(r.text) && r.work.more() {
		start, c := r.pos, r.text[r.pos]
		second := byte(0)
		if start+1 < len(r.text) {
			second = r.text[start+1]
		}
		switch {
		case c == '\n':
			r.pos++
			r.line++
			return terraformToken{kind: lineToken, line: r.line - 1}
		case c == ' ' || c == '\t' || c == '\r':
			r.pos++
		case c == '#' || c == '/' && second == '/':
			r.toLineEnd()
			r.note(start)
		case c == '/' && second == '*':
			end := bytes.Index(r.text[start+2:], []byte("*/"))
			if end < 0 {
				r.pos, r.broken = len(r.text), true
			} else {
				r.pos = start + 2 + end + 2
			}
			r.line += bytes.Count(r.text[start:r.pos], []byte("\n"))
			r.note(start)
		case c == '"':
			return r.quoted()
		case c == '<' && second == '<' && r.heredoc():
			return terraformToken{kind: stringToken, line: r.line}
		case terraformWord(c):
			number := c >= '0' && c <= '9'
			for r.pos < len(r.text) && (terraformWord(r.text[r.pos]) || number && r.text[r.pos] == '.') && r.work.more() {
				r.pos++
			}
			text := shortened(string(r.text[start:min(r.pos, start+longestName+1)]))
			return terraformToken{kind: wordToken, text: text, plain: number || text == "true" || text == "false", line: r.line}
		default:
			r.pos++
			return terraformToken{kind: c, line: r.line}
		}
	}
	return terraformToken{line: r.line}
}

// quoted reads "text", in which ${ } can hold other strings.
func (r *terraformReader) quoted() terraformToken {
	token := terraformToken{kind: stringToken, plain: true, line: r.line}
	start := r.pos + 1
	open := []byte{'"'} // The strings and brackets that are not closed yet.
	for r.pos++; r.pos < len(r.text) && r.work.more(); r.pos++ {
		c := r.text[r.pos]
		next := byte(0)
		if r.pos+1 < len(r.text) {
			next = r.text[r.pos+1]
		}
		if open[len(open)-1] != '"' {
			switch c {
			case '"', '{':
				open = append(open, c)
			case '}':
				open = open[:len(open)-1]
			case '\n':
				r.line++
			}
			continue
		}
		switch {
		case c == '"':
			if open = open[:len(open)-1]; len(open) == 0 {
				if token.plain {
					token.text = string(r.text[start:r.pos])
				}
				r.pos++
				return token
			}
		case c == '\\':
			token.plain = false
			if next != '\n' {
				r.pos++
			}
		case (c == '$' || c == '%') && next == c:
			token.plain = false
			r.pos++
		case (c == '$' || c == '%') && next == '{':
			token.plain = false
			open = append(open, '{')
			r.pos++
		case c == '\n':
			r.broken = true // A string ends on its line.
			return terraformToken{kind: stringToken, line: token.line}
		}
	}
	r.pos, r.broken = len(r.text), true // Also after a backslash at the end.
	return terraformToken{kind: stringToken, line: token.line}
}

// heredoc passes over the text between <<EOT and EOT, which can be a key.
func (r *terraformReader) heredoc() bool {
	at := r.pos + 2
	if at < len(r.text) && r.text[at] == '-' {
		at++
	}
	start := at
	for at < len(r.text) && at-start < longestName && terraformWord(r.text[at]) {
		at++
	}
	marker := r.text[start:at]
	if at < len(r.text) && r.text[at] == '\r' {
		at++
	}
	if len(marker) == 0 || at >= len(r.text) || r.text[at] != '\n' {
		return false
	}
	for r.pos = at; r.pos < len(r.text) && r.work.more(); {
		r.pos++ // The end of the line before.
		r.line++
		from := r.pos
		r.toLineEnd()
		if bytes.Equal(bytes.TrimSpace(r.text[from:r.pos]), marker) {
			return true
		}
	}
	r.broken = true
	return true
}

// terraformDepth is deeper than any setting with a rule. Blocks below it are
// only counted.
const terraformDepth = 8

type terraformBlock struct {
	path     string
	block    int
	resource *terraformResource
	starts   bool // The resource starts here, and so it ends here.
	dynamic  bool // Its content belongs to the block that it makes.
}

// read gives false when the file is cut short or has another syntax.
func (r *terraformReader) read(findings *terraformFindings) bool {
	open := []terraformBlock{{}}
	blocks, below := 0, 0
	for !findings.overflow {
		token := r.next()
		switch token.kind {
		case 0:
			findings.judge(open[len(open)-1].resource)
			return len(open) == 1 && below == 0 && !r.broken
		case '{':
			below++ // It belongs to no block that we know.
			continue
		case '}':
			switch last := open[len(open)-1]; {
			case below != 0:
				below--
			case len(open) == 1:
				r.broken = true
			default:
				if last.starts {
					findings.judge(last.resource)
				}
				open = open[:len(open)-1]
			}
			continue
		case wordToken, stringToken:
		default:
			continue
		}
		here := open[len(open)-1]
		if r.peek().kind == '=' || r.peek().kind == ':' {
			r.next()
			value := r.value()
			value.path, value.block, value.line = here.path+token.text, here.block, token.line
			if here.resource != nil && below == 0 && token.text != "" {
				here.resource.keep(value)
			}
			continue
		}
		var labels []string
		for kind := r.peek().kind; kind == wordToken || kind == stringToken; kind = r.peek().kind {
			if label := r.next(); len(labels) < 2 {
				labels = append(labels, label.text)
			}
		}
		if r.peek().kind != '{' {
			continue
		}
		r.next()
		if below != 0 || len(open) > terraformDepth {
			below++
			continue
		}
		blocks++
		inner := terraformBlock{path: here.path + token.text + ".", block: blocks, resource: here.resource}
		switch {
		case len(open) == 1:
			inner.path = ""
			if token.text == "resource" && len(labels) == 2 {
				inner.resource, inner.starts = &terraformResource{kind: labels[0], line: token.line}, true
			}
		case token.text == "dynamic" && len(labels) != 0:
			inner.path, inner.dynamic = here.path+labels[0]+".", true
		case token.text == "content" && here.dynamic:
			inner.path = here.path
		}
		open = append(open, inner)
	}
	return true
}

// value reads what follows an = sign, up to the end of the setting.
func (r *terraformReader) value() terraformValue {
	var value terraformValue
	nested, parts := 0, 0
	list := false
	for {
		token := r.peek()
		if token.kind == 0 || nested == 0 && (token.kind == lineToken || token.kind == '}' || token.kind == ',') {
			break
		}
		r.next()
		switch token.kind {
		case '[', '(', '{':
			list = list || token.kind == '[' && parts == 0 && nested == 0
			value.computed = value.computed || token.kind != '[' || parts != 0 || nested != 0
			nested++
			parts++
		case ']', ')', '}':
			nested--
			parts++
		case lineToken, ',':
		case stringToken, wordToken:
			parts++
			value.computed = value.computed || !token.plain || !list && parts != 1 || list && nested == 0
			if !value.computed {
				value.texts = append(value.texts, token.text)
			}
		default:
			parts++
			value.computed = true
		}
	}
	if value.computed {
		value.texts = nil
	}
	return value
}

// terraformComments gives where the comments are, for the marks in them.
func terraformComments(ctx context.Context, content []byte) ([][2]int, bool) {
	reader := terraformReader{text: content, line: 1, work: &parseWork{ctx: ctx}, noting: true}
	for reader.next().kind != 0 {
	}
	return reader.comments, ctx.Err() == nil
}

// scanTerraformJSONContext reads the same resources from a .tf.json file.
func scanTerraformJSONContext(ctx context.Context, content []byte, limit int) ([]engine.Observation, bool, string) {
	work := &parseWork{ctx: ctx}
	findings := terraformFindings{work: work, limit: limit}
	reader := terraformJSON{decoder: json.NewDecoder(bytes.NewReader(content)), breaks: sourceLineBreaks(ctx, content), findings: &findings}
	reader.decoder.UseNumber()
	err := reader.read()
	sort.SliceStable(findings.items, func(i, j int) bool { return findings.items[i].Line < findings.items[j].Line })
	switch {
	case ctx.Err() != nil:
		return findings.items, findings.overflow, sourceDeadlineGap
	case err != nil && !findings.overflow:
		return findings.items, false, terraformGap
	}
	return findings.items, findings.overflow, ""
}

type terraformJSON struct {
	decoder  *json.Decoder
	breaks   []int
	findings *terraformFindings
	blocks   int
}

// A jsonLevel is an object or a list that is open. steps counts the names
// from the top: resource, the kind, its name, and then the settings.
type jsonLevel struct {
	list     bool
	key      string
	wantsKey bool
	keyLine  int
	steps    int
	path     string
	block    int
	resource *terraformResource
	starts   bool
	texts    []string
	computed bool
}

func (j *terraformJSON) read() error {
	var open []jsonLevel
	for j.findings.work.more() && !j.findings.overflow {
		token, err := j.decoder.Token()
		if err == io.EOF && len(open) == 0 {
			return nil
		}
		if err != nil {
			return err
		}
		line := 1 + sort.SearchInts(j.breaks, int(j.decoder.InputOffset())-1)
		var here *jsonLevel
		if len(open) != 0 {
			here = &open[len(open)-1]
		}
		if delimiter, ok := token.(json.Delim); ok {
			switch delimiter {
			case '{', '[':
				inner := jsonLevel{list: delimiter == '[', wantsKey: delimiter == '{'}
				if here != nil {
					inner.steps, inner.path, inner.block, inner.resource = here.steps, here.path, here.block, here.resource
					inner.key, inner.keyLine = here.key, here.keyLine
					here.computed = true // A list of objects is no list of texts.
					if here.list {
						// The same step as the list itself.
					} else if inner.steps++; inner.steps > 3 && inner.steps <= terraformDepth+3 {
						inner.path += here.key + "."
					}
					if !here.list {
						here.wantsKey = true
					}
				}
				if delimiter == '{' {
					j.blocks++
					inner.block = j.blocks
					if inner.steps == 3 && len(open) > 1 && topKey(open) == "resource" && inner.resource == nil {
						inner.resource, inner.starts = &terraformResource{kind: resourceKind(open), line: line}, true
					}
				}
				open = append(open, inner)
			default:
				last := open[len(open)-1]
				open = open[:len(open)-1]
				if last.starts {
					j.findings.judge(last.resource)
				}
				if last.list && last.resource != nil && len(last.texts) != 0 && !last.computed {
					// The path of the list ends with its own name.
					last.resource.keep(terraformValue{path: strings.TrimSuffix(last.path, "."), block: last.block, line: last.keyLine, texts: last.texts})
				}
			}
			continue
		}
		if here == nil {
			return nil // The file is one plain value.
		}
		if here.wantsKey {
			here.key, _ = token.(string)
			here.key, here.keyLine, here.wantsKey = shortened(here.key), line, false
			continue
		}
		text, plain := token.(string)
		if number, ok := token.(json.Number); ok {
			text, plain = number.String(), true
		}
		plain = plain && !strings.Contains(text, "${") && !strings.Contains(text, "%{")
		if here.list {
			here.texts, here.computed = append(here.texts, text), here.computed || !plain
			continue
		}
		here.wantsKey = true
		if here.resource != nil && here.key != "" {
			value := terraformValue{path: here.path + here.key, block: here.block, line: here.keyLine, computed: !plain}
			if plain {
				value.texts = []string{text}
			}
			here.resource.keep(value)
		}
	}
	return j.findings.work.ctx.Err()
}

func topKey(open []jsonLevel) string {
	for _, level := range open {
		if !level.list {
			return level.key
		}
	}
	return ""
}

// resourceKind is the second name from the top.
func resourceKind(open []jsonLevel) string {
	for _, level := range open {
		if !level.list && level.steps == 1 {
			return level.key
		}
	}
	return ""
}
