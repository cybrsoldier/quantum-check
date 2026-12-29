// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	kubernetesGap = "Kubernetes YAML syntax could not be fully parsed"
	// notKubernetes is for a YAML file of another kind. It is no gap.
	notKubernetes = "YAML file is not for Kubernetes or Helm"
)

// helmValues are the names of files with the settings of a Helm chart.
var helmValues = regexp.MustCompile(`^(?:.*[-_.])?values(?:[-_.].*)?\.ya?ml$`)

func isHelmValues(name string) bool {
	return helmValues.MatchString(strings.ToLower(path.Base(name)))
}

// yamlInput gives the reader for a YAML file, or nothing. The start of the file
// tells it, because apiVersion is at the top. Other YAML files do not count
// towards the budgets and are no gap, however large they are.
func (s *scanner) yamlInput(name string, entry os.DirEntry) settingsParser {
	if isHelmValues(name) || s.probe != nil { // A name alone cannot say more.
		return scanKubernetesContext(isHelmValues(name))
	}
	head := s.fileHead(name, entry)
	if bytes.Contains(head, []byte("apiVersion")) {
		reader := newYAMLReader(s.ctx, head)
		reader.read()
		for _, object := range reader.objects {
			if object.version {
				return scanKubernetesContext(false)
			}
		}
	}
	if read := scanProxyYAML(name, s.options.P256); s.proxyInput(name, head, read) {
		return read
	}
	return nil
}

// keysAbove is how many names above a setting are kept, which is enough for
// tcp.serversTransports.main.tls.
const keysAbove = 4

// levelsAbove is in how many levels they are looked for, since lists in lists
// have no name.
const levelsAbove = 16

// A yamlSetting is one value under a name that has a rule.
type yamlSetting struct {
	key      string
	parent   string   // The name above it.
	above    []string // The last names above it, down to the parent.
	block    int      // The mapping it is in, to tell its neighbours.
	line     int
	text     string
	computed bool
	listed   bool // It is one entry of a list.
}

// A yamlObject is one document, or one entry of a List.
type yamlObject struct {
	version   bool
	group     string // The part of apiVersion before the slash.
	kind      string
	line      int  // Where the kind is.
	templated bool // A template can add more settings.
	cut       bool // The rest of it could not be read.
	settings  []yamlSetting
}

// A yamlLevel is a name or a list entry whose value is being read.
type yamlLevel struct {
	indent int
	key    string // Empty for a list entry.
	item   bool
	block  int // The mapping that holds the key, or that the entry is.
	object *yamlObject
	root   bool // The entry is an object of its own.
}

// The settings that are read, from the documents of each project, read on 20
// December 2026:
//
//	https://github.com/kubernetes/ingress-nginx/blob/main/docs/user-guide/nginx-configuration/annotations.md
//	https://github.com/kubernetes/ingress-nginx/blob/main/docs/user-guide/nginx-configuration/configmap.md
//	https://cert-manager.io/docs/usage/ingress/
//	https://cert-manager.io/docs/reference/api-docs/
//	https://kubernetes.io/docs/reference/config-api/kubelet-config.v1beta1/
//	https://doc.traefik.io/traefik/reference/routing-configuration/kubernetes/crd/tls/tlsoption/
//	https://istio.io/latest/docs/reference/config/networking/gateway/
//	https://github.com/openshift/api/blob/master/config/v1/types_tlssecurityprofile.go
const (
	nginxAnnotation = "nginx.ingress.kubernetes.io/"
	certAlgorithm   = "cert-manager.io/private-key-algorithm"
	certSize        = "cert-manager.io/private-key-size"
)

var (
	// nginxSettings give the directive of NGINX for an annotation.
	nginxSettings = map[string]string{
		nginxAnnotation + "ssl-protocols": "ssl_protocols", nginxAnnotation + "proxy-ssl-protocols": "ssl_protocols",
		nginxAnnotation + "ssl-ciphers": "ssl_ciphers", nginxAnnotation + "proxy-ssl-ciphers": "ssl_ciphers",
	}
	// nginxConfig is the same for the settings of the controller.
	nginxConfig = map[string]string{"ssl-protocols": "ssl_protocols", "ssl-ciphers": "ssl_ciphers", "ssl-ecdh-curve": "ssl_ecdh_curve"}

	elbAnnotations = wordSet("alb.ingress.kubernetes.io/ssl-policy service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy")
	yamlMinimums   = wordSet("minProtocolVersion minTLSVersion tlsMinVersion minVersion")
	yamlCiphers    = wordSet("cipherSuites tlsCipherSuites")
	yamlOthers     = wordSet("keyType maxProtocolVersion maxVersion tls_minimum_protocol_version tls_maximum_protocol_version cipher_suites ecdh_curves tlsMinimumProtocolVersion tlsMaximumProtocolVersion ecdhCurves algorithm size curvePreferences args command " + certAlgorithm + " " + certSize)
)

func yamlWanted(key string) bool {
	return nginxSettings[key] != "" || nginxConfig[key] != "" || elbAnnotations[key] || yamlMinimums[key] || yamlCiphers[key] || yamlOthers[key]
}

// certificateKey reads the key of a cert-manager certificate.
func certificateKey(algorithm, size string) []configuredFinding {
	switch strings.ToUpper(algorithm) {
	case "":
		return nil
	case "RSA":
		return configuredClassical("RSA", "", keySize(size), "")
	case "ECDSA":
		if size == "" {
			return configuredClassical("ECC", "", 0, "")
		}
		return keyOfCurve("p-"+size, "")
	case "ED25519":
		return configuredClassical("Ed25519", "", 0, "signature")
	case "MLDSA":
		if size == "" {
			return configuredNewMethod("ML-DSA-44") // What cert-manager takes without a size.
		}
		return configuredNewMethod("ML-DSA-" + shortened(size))
	}
	return unknownKey("", configuredNewName)
}

// findings judges the settings of one object.
func (o *yamlObject) findings(work *parseWork, helm bool, add func([]configuredFinding, int)) {
	certificate := o.group == "cert-manager.io" && o.kind == "Certificate"
	if o.kind == "Secret" || !helm && (!o.version || o.kind == "") {
		return
	}
	sizes := map[int]yamlSetting{}
	for _, setting := range o.settings {
		if setting.key == certSize || setting.key == "size" && setting.parent == "privateKey" {
			sizes[setting.block] = setting
		}
	}
	named := false
	for i, setting := range o.settings {
		if !work.more() {
			return
		}
		if setting.text == "--tls-min-version" || setting.text == "--tls-cipher-suites" {
			// The value can be the next entry of the list.
			if i+1 < len(o.settings) && o.settings[i+1].key == setting.key && o.settings[i+1].block == setting.block {
				setting.computed = o.settings[i+1].computed
				setting.text += "=" + o.settings[i+1].text
			}
		}
		add(o.judge(work, helm, certificate, setting, sizes), setting.line)
		named = named || setting.key == "algorithm" && setting.parent == "privateKey"
	}
	if !certificate || named || o.cut {
		return
	}
	if o.templated {
		add(unknownKey("", configuredElsewhere), o.line)
		return
	}
	size := ""
	for _, setting := range sizes {
		size = setting.text
	}
	found := configuredClassical("RSA", "", keySize(size), "")
	found[0].reason = "no key algorithm is set, and cert-manager then creates an RSA key"
	add(found, o.line)
}

func (o *yamlObject) judge(work *parseWork, helm, certificate bool, setting yamlSetting, sizes map[int]yamlSetting) []configuredFinding {
	key, text := setting.key, setting.text
	if !setting.computed && text == "" {
		return nil // Not set.
	}
	directive := nginxSettings[key]
	if directive == "" && (helm || o.kind == "ConfigMap" && setting.parent == "data") {
		directive = nginxConfig[key]
	}
	switch {
	case directive != "":
		if setting.computed {
			return unknownTLS(configuredElsewhere)
		}
		return fromDirective(work, directive, text)
	case elbAnnotations[key]:
		if setting.computed {
			return unknownTLS(configuredElsewhere)
		}
		return policyFindings("elb", text)
	case key == certAlgorithm, key == "algorithm" && setting.parent == "privateKey" && (helm || certificate):
		size := sizes[setting.block]
		if setting.computed {
			return unknownKey("", configuredElsewhere)
		}
		if size.computed && strings.EqualFold(text, "ECDSA") {
			return configuredClassical("ECC", "", 0, "")
		}
		if size.computed && strings.EqualFold(text, "MLDSA") {
			return unknownKey("", configuredElsewhere)
		}
		return certificateKey(text, size.text)
	case key == "minVersion":
		// A common name, so only the values of TLS count.
		if setting.computed && o.kind == "TLSOption" {
			return unknownTLS(configuredElsewhere)
		}
		if !strings.HasPrefix(text, "VersionTLS") {
			return nil
		}
		return minimumTLS(text)
	case key == "maxProtocolVersion", key == "maxVersion" && strings.HasPrefix(text, "VersionTLS"):
		return newestTLS(text)
	case yamlMinimums[key]:
		if setting.computed {
			return unknownTLS(configuredElsewhere)
		}
		return minimumTLS(text)
	case yamlCiphers[key]:
		return fromDirective(work, "ssl_ciphers", text)
	case key == "curvePreferences":
		return fromDirective(work, "ssl_ecdh_curve", text)
	case key == "args" || key == "command":
		// The options of the parts of Kubernetes itself.
		if setting.computed && strings.HasPrefix(text, "--tls-min-version=") {
			return unknownTLS(configuredElsewhere)
		}
		if version, found := strings.CutPrefix(text, "--tls-min-version="); found {
			return minimumTLS(version)
		}
		if ciphers, found := strings.CutPrefix(text, "--tls-cipher-suites="); found {
			return fromDirective(work, "ssl_ciphers", ciphers)
		}
	case setting.parent == "tls_params" || setting.parent == "tlsParams" || setting.key == "keyType": // Of Envoy, and of the chart of Traefik.
		found, _ := proxyFindings(work, setting)
		return found
	}
	return nil
}

func scanKubernetesContext(helm bool) func(context.Context, []byte, int) ([]engine.Observation, bool, string) {
	return func(ctx context.Context, content []byte, limit int) ([]engine.Observation, bool, string) {
		reader := newYAMLReader(ctx, content)
		reader.read()
		ours := helm
		for _, object := range reader.objects {
			ours = ours || object.version && object.kind != ""
		}
		if !ours && ctx.Err() == nil {
			return nil, false, notKubernetes
		}
		var items []engine.Observation
		overflow := false
		for _, object := range reader.objects {
			object.findings(reader.work, helm, func(found []configuredFinding, line int) {
				for _, one := range found {
					if len(items) >= limit {
						overflow = true
						return
					}
					items = append(items, one.observation("kubernetes", line))
				}
			})
			if overflow || !reader.work.more() {
				break
			}
		}
		sort.SliceStable(items, func(i, j int) bool { return items[i].Line < items[j].Line })
		switch {
		case ctx.Err() != nil:
			return items, overflow, sourceDeadlineGap
		case reader.lost() && !overflow:
			return items, false, kubernetesGap
		}
		return items, overflow, ""
	}
}

// yamlReader reads the part of YAML that settings use: names, values, lists,
// quoted text, text blocks and the short form with brackets. Templates of Helm
// are passed over. Every byte is read once.
type yamlReader struct {
	text     []byte
	pos      int
	line     int
	work     *parseWork
	levels   []yamlLevel
	object   *yamlObject
	objects  []*yamlObject
	blocks   int
	comments [][2]int
	broken   bool
	brokenAt int // Where the part starts that could not be read.
}

func newYAMLReader(ctx context.Context, content []byte) *yamlReader {
	reader := &yamlReader{text: bytes.TrimPrefix(content, []byte(settingsBOM)), line: 1, work: &parseWork{ctx: ctx}}
	reader.document()
	return reader
}

// fail gives up on the rest of the file.
func (r *yamlReader) fail(start int) {
	r.broken, r.brokenAt = true, start
	r.current().cut = true
	r.pos = len(r.text)
}

// yamlHints are in the names of all settings that are read.
var yamlHints = [][]byte{[]byte("ssl-"), []byte("tls"), []byte("TLS"), []byte("minVersion"), []byte("minProtocolVersion"), []byte("ipherSuites"), []byte("private-key"),
	[]byte("privateKey"), []byte("curvePreferences"), []byte("cert-manager.io")}

// lost says if the part that could not be read can hold a setting. What its
// document says above that place, such as privateKey, can belong to it.
func (r *yamlReader) lost() bool {
	if !r.broken {
		return false
	}
	rest := r.text[max(0, bytes.LastIndex(r.text[:r.brokenAt], []byte("\n---"))):]
	return slices.ContainsFunc(yamlHints, func(hint []byte) bool { return bytes.Contains(rest, hint) })
}

func (r *yamlReader) newObject() *yamlObject {
	object := &yamlObject{}
	r.objects = append(r.objects, object)
	return object
}

func (r *yamlReader) document() {
	r.levels = nil
	r.object = r.newObject()
	r.blocks++
}

func (r *yamlReader) at(offset int) byte {
	if r.pos+offset < len(r.text) {
		return r.text[r.pos+offset]
	}
	return 0
}

func (r *yamlReader) starts(sign string) bool {
	return len(r.text)-r.pos >= len(sign) && string(r.text[r.pos:r.pos+len(sign)]) == sign
}

// toLineEnd goes to the line break, and nextLine goes past it.
func (r *yamlReader) toLineEnd() {
	if end := bytes.IndexByte(r.text[r.pos:], '\n'); end >= 0 {
		r.pos += end
	} else {
		r.pos = len(r.text)
	}
}

func (r *yamlReader) nextLine() {
	r.toLineEnd()
	if r.pos < len(r.text) {
		r.pos++
		r.line++
	}
}

func (r *yamlReader) blanks() int {
	start := r.pos
	for r.at(0) == ' ' || r.at(0) == '\t' {
		r.pos++
	}
	return r.pos - start
}

func (r *yamlReader) comment() {
	start := r.pos
	r.toLineEnd()
	r.comments = append(r.comments, [2]int{start, r.pos})
}

// template passes over {{ }}, which can have more than one line.
func (r *yamlReader) template() {
	end := bytes.Index(r.text[r.pos:], []byte("}}"))
	if end < 0 {
		r.fail(r.pos)
		return
	}
	r.line += bytes.Count(r.text[r.pos:r.pos+end], []byte("\n"))
	r.pos += end + 2
}

func (r *yamlReader) lineIsBlank() bool {
	return r.at(0) == '\n' || r.at(0) == '\r' || r.pos >= len(r.text)
}

func (r *yamlReader) read() {
	for r.pos < len(r.text) && r.work.more() {
		start := r.pos
		r.blanks()
		indent := r.pos - start
		switch {
		case r.lineIsBlank():
		case r.at(0) == '#':
			r.comment()
		case indent == 0 && r.at(0) == '%':
		case indent == 0 && (r.starts("---") || r.starts("...")) && (r.at(3) <= ' '):
			r.document()
			r.pos += 3
			r.blanks()
			if r.at(0) == '#' {
				r.comment()
			}
		case r.starts("{{"):
			r.object.templated = true
			r.template()
		default:
			r.node(indent, start)
		}
		r.nextLine()
	}
}

// node reads what is on a line after its blanks.
func (r *yamlReader) node(indent, lineStart int) {
	for r.at(0) == '-' && (r.at(1) <= ' ') && r.work.more() {
		for len(r.levels) != 0 {
			last := r.levels[len(r.levels)-1]
			if last.indent < indent || last.indent == indent && !last.item {
				break
			}
			r.levels = r.levels[:len(r.levels)-1]
		}
		r.item(indent)
		r.pos++
		r.blanks()
		if r.lineIsBlank() {
			return
		}
		if r.at(0) == '#' {
			r.comment()
			return
		}
		indent = r.pos - lineStart
	}
	for len(r.levels) != 0 && r.levels[len(r.levels)-1].indent >= indent {
		r.levels = r.levels[:len(r.levels)-1]
	}
	if key, found := r.key(); found {
		r.enter(indent, key)
		r.value(indent)
		return
	}
	// A list entry with a plain value. Its text can go on below the dash.
	parent := -1
	if len(r.levels) != 0 {
		parent = r.levels[len(r.levels)-1].indent
	}
	r.value(parent)
}

// item starts a list entry. An entry of a List is an object of its own.
func (r *yamlReader) item(indent int) {
	r.blocks++
	level := yamlLevel{indent: indent, item: true, block: r.blocks, object: r.current()}
	if len(r.levels) == 1 && r.levels[0].key == "items" {
		level.object, level.root = r.newObject(), true
	}
	r.levels = append(r.levels, level)
}

func (r *yamlReader) current() *yamlObject {
	if len(r.levels) != 0 {
		return r.levels[len(r.levels)-1].object
	}
	return r.object
}

func (r *yamlReader) enter(indent int, key string) {
	r.blocks++
	r.levels = append(r.levels, yamlLevel{indent: indent, key: key, block: r.blocks, object: r.current()})
}

// key reads a name and its colon. Without a colon it goes back to the start,
// and the value then reads the same line once more.
func (r *yamlReader) key() (string, bool) {
	start, line := r.pos, r.line
	if c := r.at(0); c == '"' || c == '\'' {
		text, _ := r.quoted()
		r.blanks()
		if r.line == line && r.at(0) == ':' && r.at(1) <= ' ' {
			r.pos++
			return shortened(text), true
		}
		r.pos, r.line = start, line
		return "", false
	}
	if strings.IndexByte("{[&*!|>#", r.at(0)) >= 0 {
		return "", false
	}
	for ; r.pos < len(r.text) && r.at(0) != '\n' && r.work.more(); r.pos++ {
		if r.starts("{{") {
			end := bytes.Index(r.text[r.pos:], []byte("}}"))
			if end < 0 || bytes.IndexByte(r.text[r.pos:r.pos+end], '\n') >= 0 {
				break
			}
			r.pos += end + 1
			continue
		}
		if r.at(0) == '#' && r.pos > start && r.text[r.pos-1] <= ' ' {
			break
		}
		if r.at(0) == ':' && r.at(1) <= ' ' {
			key := bytes.TrimSpace(r.text[start:min(r.pos, start+longestName+1)])
			r.pos++
			return shortened(string(key)), true
		}
	}
	r.pos = start
	return "", false
}

// quoted reads "text" or 'text'. It is computed with a template or an escape.
func (r *yamlReader) quoted() (text string, computed bool) {
	quote := r.at(0)
	start := r.pos + 1
	for r.pos++; r.pos < len(r.text) && r.work.more(); r.pos++ {
		switch c := r.at(0); {
		case r.starts("{{"):
			computed = true
			r.template()
			r.pos-- // The loop goes on after it.
		case c == '\\' && quote == '"':
			computed = true
			if r.at(1) != '\n' {
				r.pos++
			}
		case c == quote && quote == '\'' && r.at(1) == quote:
			computed = true
			r.pos++
		case c == quote:
			body := r.text[start:r.pos]
			r.pos++
			if computed || yamlVariable(body) {
				return "", true
			}
			return string(body), false
		case c == '\n':
			r.line++
		}
	}
	r.fail(start) // Also after a backslash at the end.
	return "", true
}

// yamlVariable finds what Helm, Flux, OpenShift or a shell fills in later.
func yamlVariable(text []byte) bool {
	return bytes.Contains(text, []byte("{{")) || bytes.Contains(text, []byte("${")) || bytes.Contains(text, []byte("$("))
}

// save keeps a value when its name has a rule, and what the object is.
func (r *yamlReader) save(text string, computed bool, line int) {
	at := len(r.levels) - 1
	listed := false
	for at >= 0 && r.levels[at].item && !listed {
		at--
		listed = true
	}
	if at < 0 || r.levels[at].item {
		return
	}
	level := r.levels[at]
	top := at == 0 || r.levels[at-1].root
	if top && !listed && !computed {
		switch level.key {
		case "apiVersion":
			group, _, _ := strings.Cut(text, "/")
			level.object.version, level.object.group = text != "", shortened(group)
		case "kind":
			level.object.kind, level.object.line = shortened(text), line
		}
	}
	if top && !listed && computed && (level.key == "kind" || level.key == "apiVersion") {
		// A template decides it, so it is one of Kubernetes.
		if level.key == "kind" {
			level.object.kind, level.object.line = "?", line
		} else {
			level.object.version = true
		}
	}
	inside := !top && (r.levels[at-1].key == "spec" || r.levels[at-1].key == "privateKey")
	if level.key == "<<" && (top || inside) || computed && (level.key == "privateKey" || level.key == "spec") {
		level.object.templated = true // Settings come from another place.
	}
	if !yamlWanted(level.key) {
		return
	}
	setting := yamlSetting{key: level.key, line: line, text: text, computed: computed, listed: listed}
	if at > 0 {
		setting.parent, setting.block = r.levels[at-1].key, r.levels[at-1].block
	}
	for i := at - 1; i >= max(0, at-levelsAbove) && len(setting.above) < keysAbove; i-- {
		if !r.levels[i].item {
			setting.above = append(setting.above, r.levels[i].key)
		}
	}
	slices.Reverse(setting.above)
	level.object.settings = append(level.object.settings, setting)
}

// value reads what follows a name or a dash. Text of a block or of more lines
// is indented more than its parent.
func (r *yamlReader) value(parent int) {
	for r.work.more() {
		r.blanks()
		if c := r.at(0); (c != '&' && c != '!') || r.pos >= len(r.text) {
			break
		}
		for r.at(0) > ' ' { // An anchor or a tag.
			r.pos++
		}
	}
	line := r.line
	switch c := r.at(0); {
	case r.lineIsBlank():
		return
	case c == '#':
		r.comment()
		return
	case c == '|' || c == '>':
		r.textBlock(parent)
		return
	case r.starts("{{"):
	case c == '{' || c == '[':
		r.flow()
		r.ending()
		return
	case c == '"' || c == '\'':
		text, computed := r.quoted()
		r.save(text, computed, line)
		r.ending()
		return
	}
	alias := r.at(0) == '*'
	comments := len(r.comments)
	text, computed := r.plain(false)
	if !computed && !alias && len(r.comments) == comments {
		text = r.more(text, parent)
	}
	r.save(text, computed || alias, line)
}

// more adds the lines that plain text goes on with. They are indented more than
// its parent, and a bracket or a quote in them is only text.
func (r *yamlReader) more(text string, parent int) string {
	if parent < 0 {
		return text
	}
	for r.work.more() {
		lineEnd, line := r.pos, r.line
		indent := 0
		for r.pos < len(r.text) && r.work.more() { // Past empty lines.
			r.nextLine()
			if indent = r.blanks(); !r.lineIsBlank() || r.pos >= len(r.text) {
				break
			}
		}
		start := r.pos
		if r.pos >= len(r.text) || indent <= parent || r.at(0) == '#' || r.starts("{{") || r.named() {
			r.pos, r.line = lineEnd, line
			return text
		}
		r.toLineEnd()
		if len(text) < longestYAMLText {
			text += " " + string(bytes.TrimSpace(r.text[start:r.pos]))
		}
	}
	return text
}

// named says if a line starts with a name and a colon. In plain text of more
// lines that is an error, so it is read as a setting.
func (r *yamlReader) named() bool {
	before, cut := *r, r.current().cut
	if end := bytes.IndexByte(r.text[r.pos:], '\n'); end >= 0 {
		r.text = r.text[:r.pos+end] // Nothing after the line is read for it.
	}
	_, found := r.key()
	*r = before
	r.current().cut = cut
	return found
}

// Longer text than this is no list of ciphers or curves.
const longestYAMLText = 64 << 10

// ending finds a comment after a value.
func (r *yamlReader) ending() {
	if r.blanks() != 0 && r.at(0) == '#' {
		r.comment()
	}
}

// plain reads text without quotes, up to a comment or the end of its line. In
// brackets a comma or a bracket ends it too.
func (r *yamlReader) plain(inFlow bool) (string, bool) {
	start, computed := r.pos, false
	end := -1
	for ; r.pos < len(r.text) && r.at(0) != '\n' && r.work.more(); r.pos++ {
		c := r.at(0)
		if r.starts("{{") {
			computed = true
			r.template()
			r.pos--
			continue
		}
		if inFlow && (c == ',' || c == ']' || c == '}' || c == '{' || c == '[' || c == ':' && strings.IndexByte(" \t\r\n,]}", r.at(1)) >= 0) {
			if c == '{' && r.pos > start && r.text[r.pos-1] == '$' {
				computed = true // ${NAME}
				for r.at(0) != '}' && r.at(0) != '\n' && r.pos < len(r.text) {
					r.pos++
				}
				if r.at(0) != '}' {
					r.pos--
				}
				continue
			}
			break
		}
		if c == '#' && r.pos > start && (r.text[r.pos-1] == ' ' || r.text[r.pos-1] == '\t') {
			end = r.pos
			if !inFlow {
				r.comment()
			}
			break
		}
	}
	if end < 0 {
		end = r.pos
	}
	if computed {
		return "", true
	}
	body := bytes.TrimSpace(r.text[start:end])
	if yamlVariable(body) {
		return "", true
	}
	return string(body), false
}

// textBlock passes over the lines of a text block. It can hold a key, so
// nothing of it is kept.
func (r *yamlReader) textBlock(parent int) {
	r.save("", true, r.line)
	for r.pos < len(r.text) && r.work.more() {
		r.toLineEnd()
		if r.pos >= len(r.text) {
			return
		}
		lineEnd := r.pos
		r.pos++
		start := r.pos
		r.blanks()
		indent := r.pos - start
		if !r.lineIsBlank() && indent <= parent && !r.starts("{{") {
			r.pos = lineEnd // The caller goes to the next line.
			return
		}
		r.line++
		if r.starts("{{") {
			r.template()
		}
	}
}

// flow reads {name: value} and [value], which can have more than one line and
// can be a whole document in the form of JSON.
func (r *yamlReader) flow() {
	base, start := len(r.levels), r.pos
	const inside = int(^uint(0) >> 1)
	var open []bool // True for a list.
	var marks []int // How many levels there were before each bracket.
	defer func() { r.levels = r.levels[:base] }()
	entry := func() { // The start of one value of a list.
		if len(open) != 0 && open[len(open)-1] {
			r.levels = r.levels[:marks[len(marks)-1]]
			r.item(inside)
		}
	}
	for r.pos < len(r.text) && r.work.more() {
		c := r.at(0)
		switch {
		case c == '\n':
			r.line++
			r.pos++
		case c <= ' ':
			r.pos++
		case c == '#':
			r.comment()
		case r.starts("{{"):
			entry()
			r.template()
			r.save("", true, r.line)
		case c == '{' || c == '[':
			if len(open) != 0 {
				entry()
			}
			open, marks = append(open, c == '['), append(marks, len(r.levels))
			r.pos++
		case c == '}' || c == ']':
			r.pos++
			last := len(open) - 1
			r.levels = r.levels[:marks[last]]
			if open, marks = open[:last], marks[:last]; last == 0 {
				return
			}
		case c == ',':
			r.pos++
			if last := len(open) - 1; !open[last] {
				r.levels = r.levels[:marks[last]]
			}
		default:
			line := r.line
			var text string
			var computed bool
			if c == '"' || c == '\'' {
				text, computed = r.quoted()
			} else {
				before := r.pos
				if text, computed = r.plain(true); r.pos == before {
					r.pos++ // A sign that stands alone.
					continue
				}
			}
			r.blanks()
			if last := len(open) - 1; !open[last] && r.at(0) == ':' && len(r.levels) == marks[last] {
				r.pos++
				r.enter(inside, shortened(text))
				continue
			}
			entry()
			r.save(text, computed, line)
		}
	}
	if r.broken || r.pos >= len(r.text) {
		r.fail(start)
	}
}

// yamlComments gives where the comments are, for the marks in them.
func yamlComments(ctx context.Context, content []byte) ([][2]int, bool) {
	reader := newYAMLReader(ctx, content)
	reader.read()
	return reader.comments, ctx.Err() == nil
}
