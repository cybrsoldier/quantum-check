// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"slices"
	"strings"
)

// This part decides what happens with a call whose function was not found. Only
// when it is certain that the call belongs to a library is it left out. In all
// other cases the finding without a value has to stay, because the call can be
// one of a function that is followed.

type originKind int

const (
	notKnown originKind = iota // It can be of the project.
	library                    // A module of a library, or something with a name in it.
	theirs                     // An object that a library made, or a plain value such as a text.
)

// A projectOrigin says where a thing is from.
type projectOrigin struct {
	thing  projectThing // Of the project, when that is known.
	kind   originKind
	closed bool   // The library never gives back an object of the project, as a container or a framework does.
	parts  int    // How many names are after the module: 1 for app.state.
	name   string // The last one of them.
}

// open says if a call whose function was not found can still be one of the
// project.
func (n *projectNames) open(file *projectFile, call projectCall) bool {
	n.steps = 0
	return n.origin(file, call.function, call.class, call.callee, true, 0).kind == notKnown
}

// mayBeOurs is the same for the object that a name stands for.
func (n *projectNames) mayBeOurs(file *projectFile, scope *projectFunction, class *projectClass, name string) bool {
	n.steps = 0
	return n.origin(file, scope, class, name, false, 0).kind == notKnown
}

// origin reads a name from its start. With called, the last part of it is a
// function that is called.
func (n *projectNames) origin(file *projectFile, scope *projectFunction, class *projectClass, name string, called bool, depth int) projectOrigin {
	if n.steps++; depth > namesDeep || n.steps > namesSteps || len(name) > 4*longestCallee {
		return projectOrigin{}
	}
	parts := strings.Split(name, ".")
	at, from := n.whole(file, scope, class, parts, depth)
	if at == 0 {
		at = 1
		plain := strings.TrimRight(parts[0], "()")
		from = n.start(file, scope, class, plain, len(parts) > 1, called && len(parts) == 1, depth)
		from = n.given(file, from, plain, (len(parts[0])-len(plain))/2, depth)
	}
	for ; at < len(parts); at++ {
		plain := strings.TrimRight(parts[at], "()")
		last := at == len(parts)-1
		from = n.part(file, from, plain, last && called, last, depth)
		from = n.given(file, from, plain, (len(parts[at])-len(plain))/2, depth)
	}
	return from
}

// whole reads a module of Python with dots in its name: import shop.keys.
func (n *projectNames) whole(file *projectFile, scope *projectFunction, class *projectClass, parts []string, depth int) (int, projectOrigin) {
	if file.language != "python" {
		return 0, projectOrigin{}
	}
	for end := min(len(parts)-1, namesDeep); end > 1; end-- {
		name := strings.Join(parts[:end], ".")
		for around := scope; around != nil; around = around.outer {
			if what := around.names[name]; what != nil && strings.Contains(what.path, ".") {
				return end, n.meant(file, around, class, what, depth)
			}
		}
	}
	return 0, projectOrigin{}
}

// start says where the first word of a name is from.
func (n *projectNames) start(file *projectFile, scope *projectFunction, class *projectClass, name string, more, called bool, depth int) projectOrigin {
	switch {
	case name == unnamed || name == "":
		return projectOrigin{}
	case name == ownObject[file.language] || name == "cls" || name == "super" || name == "base":
		if class == nil {
			if more && file.language == "typescript" {
				return projectOrigin{} // this.keys.make, in function Server() {}
			}
			return projectOrigin{kind: theirs}
		}
		if name == "super" || name == "base" {
			return projectOrigin{thing: projectThing{class: class, object: true}} // What its bases have.
		}
		return projectOrigin{thing: projectThing{class: class, object: name != "cls"}}
	}
	what, in, hidden := n.lookup(file, scope, class, name)
	switch {
	case hidden:
		return projectOrigin{}
	case what != nil:
		if in == nil { // A field of C#, without this.
			in = what.in
		}
		return n.meant(file, in, class, what, depth)
	}
	if thing := n.first(file, scope, class, name, more, depth); !thing.unknown() {
		return projectOrigin{thing: thing}
	}
	if file.language == "python" && class != nil && (class.names[name] != nil || len(class.methods[name]) != 0 ||
		slices.ContainsFunc(file.classes, func(one *projectClass) bool { return one.outer == class && one.name == name })) {
		return projectOrigin{} // In the body of a class: keys = Keys()
	}
	return n.undefined(file, class, name, more, called)
}

// undefined says the same for a name that the project does not have.
func (n *projectNames) undefined(file *projectFile, class *projectClass, name string, more, called bool) projectOrigin {
	switch file.language {
	case "go":
		if goBuiltins[name] || name == "C" {
			return projectOrigin{kind: library, closed: name != "new", name: name}
		}
		if what := file.top.names["."]; called && (what == nil || !what.unclear && n.outside(file, what)) { // import . "acme.io/shop/keys"
			return projectOrigin{kind: library}
		}
	case "python":
		if pythonValues[name] {
			return projectOrigin{kind: library, closed: true, name: name}
		}
		if more || isGlobal(file.text, name) || nothingYet[name] { // lambda keys: keys.make(1024)
			return projectOrigin{}
		}
		if !slices.ContainsFunc(file.wild, func(place string) bool { return !n.outside(file, &projectName{path: place, name: "*"}) }) {
			return projectOrigin{kind: library, name: name}
		}
	case "typescript":
		if !scriptValues[name] && !scriptGlobals[name] { // Such as one that a script before this one made.
			return projectOrigin{}
		}
		return projectOrigin{kind: library, closed: scriptValues[name], name: name}
	case "csharp":
		if n.canName(file, name) || nothingYet[name] || more && typeParameter(name) || more && name[0] >= 'a' && name[0] <= 'z' && !csharpValues[name] || n.usedAs(file, name) != nil ||
			more && class != nil && !csharpValues[name] && n.inherits(class) || bytes.Contains(file.text, []byte("::"+name)) {
			return projectOrigin{}
		}
		return projectOrigin{kind: library, closed: csharpValues[name], name: name}
	}
	return projectOrigin{}
}

// isGlobal says if a function of Python gives a name of its file a value.
func isGlobal(text []byte, name string) bool {
	for at := 0; ; {
		next := bytes.Index(text[at:], []byte("global "))
		if next < 0 {
			return false
		}
		at += next + len("global ")
		line, _, _ := bytes.Cut(text[at:], []byte("\n"))
		if slices.ContainsFunc(plainWords.FindAll(line, longestList), func(word []byte) bool { return string(word) == name }) {
			return true
		}
	}
}

// shapeName says if a name of C# is one that interfaces have: IKeyMaker, and
// not IOBase.
func shapeName(name string) bool {
	return len(name) > 1 && name[0] == 'I' && name[1] >= 'A' && name[1] <= 'Z' && (len(name) == 2 || name[2] >= 'a' && name[2] <= 'z')
}

// typeParameter says if a name of C# is one that stands for a type: TKey.
func typeParameter(name string) bool {
	return name != "" && name[0] == 'T' && (len(name) == 1 || name[1] >= 'A' && name[1] <= 'Z')
}

// inherits says if a class of C# is made from one of a library, so that it can
// have fields that are not seen here.
func (n *projectNames) inherits(class *projectClass) bool {
	for i, base := range class.bases {
		last := base[strings.LastIndexByte(base, '.')+1:]
		if len(last) > 1 && !shapeName(last) && n.base(class, i, 0) == nil {
			return true
		}
	}
	return false
}

// meant says it for what a name stands for.
func (n *projectNames) meant(file *projectFile, scope *projectFunction, class *projectClass, what *projectName, depth int) projectOrigin {
	if n.steps++; n.steps > namesSteps || depth > namesDeep {
		return projectOrigin{}
	}
	switch {
	case what.unclear:
	case what.function != nil:
		return projectOrigin{thing: projectThing{functions: []*projectFunction{what.function}}}
	case what.class != nil:
		return projectOrigin{thing: projectThing{class: what.class}}
	case what.path != "":
		if thing := n.imported(file, what, depth); !thing.unknown() {
			return projectOrigin{thing: thing}
		}
		if n.outside(file, what) {
			from := projectOrigin{kind: library, closed: closedLibrary(file.language, what.path), name: what.name}
			if what.name != "*" && what.name != defaultName && file.language == "typescript" || what.name != "*" && file.language == "python" {
				from.parts = 1
			}
			return from
		}
	case what.typed != "":
		return n.ofType(file, scope, class, what.typed, depth)
	case what.holds != "":
		return n.origin(file, scope, class, what.holds, false, depth+1)
	}
	return projectOrigin{}
}

// outside says if a name is brought in from something that is certainly not in
// the project.
func (n *projectNames) outside(file *projectFile, what *projectName) bool {
	switch file.language {
	case "typescript":
		if strings.HasPrefix(what.path, ".") { // Such as ../dist, which is made from the files here.
			return false
		}
		if _, found := n.index.scriptFile(file.name, what.path); found {
			return false
		}
		if _, _, found := n.index.pack(what.path); found || n.index.eitherOf(file.name, what.path) {
			return false
		}
		first, below, _ := strings.Cut(what.path, "/")
		if closedLibrary(file.language, what.path) || nodeModules[strings.TrimPrefix(first, "node:")] {
			return true
		}
		if scope := strings.HasPrefix(first, "@"); scope && below != "" {
			below, _, _ = strings.Cut(below, "/")
			first += "/" + below
		}
		if n.index.near[first] { // "@acme/keys": "file:../keys"
			return false
		} else if n.index.depends[first] {
			return true
		} else if len(n.index.depends) != 0 { // A name that a setting gives to a file.
			return false
		}
		return !strings.Contains(what.path, "/") && // '@acme/keys' can be a folder of the project.
			len(n.index.named(wordHash([]byte(importedName+strings.TrimLeft(what.path, "@#~$"))))) == 0
	case "go":
		return !n.index.goNear(file.name, what.path)
	}
	if first, below, dotted := strings.Cut(what.path, "."); !dotted && first != "" { // from shop import keys, in the folder shop.
		if _, found := n.index.byName[what.name+".py"]; found && what.name != "*" {
			return false
		}
	} else if first != "" {
		place := strings.ReplaceAll(below, ".", "/")
		for _, name := range []string{place + ".py", place + "/__init__.py", place + "/" + what.name + ".py"} {
			if _, found := n.index.byName[name]; found { // from shop.keys import make
				return false
			}
		}
	}
	return n.imported(file, what, 0).unknown() && n.imported(file, &projectName{path: what.path, name: "*"}, 0).unknown() &&
		len(n.index.ending(strings.ReplaceAll(what.path, ".", "/"), "python")) == 0
}

// elsewhereNamed says if a class of the project is made from something with this
// name that is not the project's: class Signer : ISigner, with using Vendor;.
func (n *projectNames) elsewhereNamed(name string) bool {
	if known, seen := n.vendors[name]; seen {
		return known
	}
	found, files := false, n.index.bases[name]
	for i, at := range files {
		file := n.load(at)
		if found = i == mostShapes || file == nil || slices.ContainsFunc(file.classes, func(class *projectClass) bool {
			return slices.ContainsFunc(class.bases, func(base string) bool {
				return base[strings.LastIndexByte(base, '.')+1:] == name && n.typeNamed(file, class, base, 0) == nil
			})
		}); found {
			break
		}
	}
	if n.vendors == nil {
		n.vendors = map[string]bool{}
	}
	n.vendors[name] = found
	return found
}

// mostShapes is how many files are read to see where an interface comes from.
const mostShapes = 32

// ofType says it for an object of a type.
func (n *projectNames) ofType(file *projectFile, scope *projectFunction, class *projectClass, typed string, depth int) projectOrigin {
	if of := n.typeNamed(file, class, typed, depth); of != nil {
		return projectOrigin{thing: projectThing{class: of, object: true}}
	}
	object := projectOrigin{kind: theirs, name: typed}
	first, _, dotted := strings.Cut(typed, ".")
	switch file.language {
	case "csharp":
		last := typed[strings.LastIndexByte(typed, '.')+1:]
		if last == "" || csharpOpen[last] || len(n.index.classes[last]) == 0 && len(n.index.bases[last]) != 0 || typeParameter(last) || shapeName(last) && !csharpValues[last] && (len(n.index.classes[last]) == 0 || n.elsewhereNamed(last)) || last == typed && n.canName(file, last) || last != typed && len(n.index.classes[last]) != 0 || n.usedAs(file, first) != nil {
			return projectOrigin{}
		}
		return object
	case "go":
		if !dotted {
			if !goBuiltins[typed] {
				return projectOrigin{} // The name of another type, or one that stands for more than one.
			}
			object.closed = true
			return object
		}
	case "python":
		if pythonValues[typed] {
			object.closed = typed != "dict" && typed != "list" && typed != "tuple" && typed != "set" && typed != "type"
			return object
		}
	case "typescript":
		if scriptValues[typed] {
			object.closed = true
			return object
		}
	}
	what, _, hidden := n.lookup(file, scope, class, first)
	if what == nil && !hidden {
		what = file.top.names[first]
	}
	if file.language == "go" && what != nil && goShapes[what.path+typed[len(first):]] { // Something of the project can be behind it.
		return projectOrigin{}
	}
	if hidden || what == nil || what.path == "" || !n.imported(file, what, depth).unknown() || !n.outside(file, what) {
		return projectOrigin{}
	}
	if strings.HasPrefix(what.path, "typing") || strings.HasPrefix(what.path, "collections.abc") { // Any, Protocol
		return projectOrigin{}
	}
	if len(n.index.bases[typed[strings.LastIndexByte(typed, '.')+1:]]) != 0 { // A class of the project is made from it.
		return projectOrigin{}
	}
	object.closed = closedLibrary(file.language, what.path)
	return object
}

// part says it for a name after a dot.
func (n *projectNames) part(file *projectFile, from projectOrigin, name string, called, last bool, depth int) projectOrigin {
	switch {
	case !from.thing.unknown():
		if thing := n.member(from.thing, name, depth); !thing.unknown() {
			return projectOrigin{thing: thing}
		}
		if from.thing.class != nil {
			return n.field(from.thing.class, name, called, depth)
		}
		if from.thing.path != "" {
			return projectOrigin{kind: library, name: name}
		}
		return projectOrigin{}
	case from.kind == notKnown:
		return from
	case from.closed && file.language != "csharp" && file.language != "go" && (!called && len(n.index.giving(name)) != 0 || givesBack[name] && pythonLists[from.name]):
		return projectOrigin{} // server.keys = Keys(), and server.keys.make(1024)
	case from.closed:
		from.parts++
		from.name = name
		return from
	case from.kind == library && file.language == "typescript" && wholeScript[from.name] && from.parts == 0: // window.keys.make
		return n.undefined(file, nil, name, !last, called)
	case file.language == "typescript" && (name == "subtle" || name == "crypto"): // window.crypto.subtle
		return projectOrigin{kind: library, closed: true, name: name}
	case file.language == "go" && from.kind == theirs: // An interface of a library, or a field of one.
		return projectOrigin{}
	case called && from.parts == 0:
		from.parts, from.name = 1, name
		return from
	case file.language == "go" && last && from.parts != 0, file.language == "csharp" && from.kind == theirs && !csharpValues[from.name]: // sdk.DefaultMaker.Make(1024)
		return projectOrigin{}
	case file.language == "go", file.language == "csharp" && !csharpHolders[from.name]:
		from.parts, from.name = from.parts+1, name
		return from
	case from.kind == library && from.parts == 0: // app.state
		from.parts, from.name = 1, name
		return from
	case called && from.kind == library && strings.ToUpper(from.name[:min(1, len(from.name))]) == from.name[:min(1, len(from.name))] && from.name != "": // Signer.generate(1024)
		from.parts, from.name = from.parts+1, name
		return from
	}
	return projectOrigin{}
}

// given says it for what a call gives back.
func (n *projectNames) given(file *projectFile, from projectOrigin, name string, times, depth int) projectOrigin {
	for ; times > 0; times-- {
		switch {
		case !from.thing.unknown():
			if thing := n.result(from.thing, depth); !thing.unknown() {
				from = projectOrigin{thing: thing}
				continue
			}
			if len(from.thing.functions) != 1 {
				return projectOrigin{}
			}
			function := from.thing.functions[0]
			if function.gives != "" {
				from = n.ofType(function.file, function, function.class, function.gives, depth+1)
			} else if what := function.results[""]; what != nil {
				from = n.meant(function.file, function, function.class, what, depth+1)
			} else {
				return projectOrigin{}
			}
		case from.kind == notKnown:
			return from
		case from.closed:
			from.kind, from.parts = theirs, 0
		case from.kind == library && file.language != "go" && file.language != "csharp" && name != "" && name[0] >= 'A' && name[0] <= 'Z': // Signer()
			if standsFor[name] {
				return projectOrigin{}
			}
			from = projectOrigin{kind: theirs, name: name}
		case from.kind == library && file.language == "csharp" && name != "" && bytes.Contains(file.text, []byte("new "+name)): // Load() can be a method that the class has from a library, too.
			from = projectOrigin{kind: theirs, name: name}
		default:
			return projectOrigin{}
		}
	}
	return from
}

// field says it for something of a class that is no method the project has.
func (n *projectNames) field(class *projectClass, name string, called bool, depth int) projectOrigin {
	if class.shape || class.like != "" {
		return projectOrigin{}
	}
	list, others := []*projectClass{class}, false
	for i := 0; i < len(list) && i < projectBases; i++ {
		for _, part := range n.parts(list[i], name) {
			if what := part.names[name]; what != nil {
				in := what.in
				if in == nil {
					in = part.function
				}
				return n.meant(part.file, in, part, what, depth+1)
			}
			if len(part.methods[name]) != 0 || len(part.spread) != 0 || len(part.methods["__getattr__"]) != 0 || len(part.methods["__getattribute__"]) != 0 {
				return projectOrigin{} // It is not clear if that one is meant.
			}
			for which, base := range part.bases {
				of := n.base(part, which, depth)
				last := base[strings.LastIndexByte(base, '.')+1:]
				switch {
				case of == nil && base == unnamed:
					return projectOrigin{}
				case of == nil && !plainBases[last] && (part.file.language == "python" || part.file.language == "typescript") && n.origin(part.file, part.function, part.outer, base, false, depth+1).kind == notKnown:
					return projectOrigin{}
				case of == nil && (len(n.index.classes[last]) != 0 || len(n.index.declared[last]) != 0):
					return projectOrigin{}
				case of == nil:
					others = others || !plainBases[last]
				case of.shape && class.file.language == "go": // type Server struct { KeyMaker }
					return projectOrigin{}
				case !of.shape && !slices.Contains(list, of):
					list = append(list, of)
				}
			}
		}
	}
	if called && (class.file.language == "python" || class.file.language == "typescript") && len(n.index.bases[class.name]) != 0 {
		return projectOrigin{} // class Keys(Mixin, Maker), where the mixin calls what Maker has.
	}
	if called && class.file.language == "typescript" && (class.name == "" || bytes.Contains(class.file.text, []byte(class.name+".prototype"))) {
		return projectOrigin{} // Object.assign(App.prototype, Keys.prototype), and an object that is added to another one.
	}
	if called || others && class.file.language == "go" {
		return projectOrigin{kind: theirs, name: name}
	}
	return projectOrigin{} // Something gives the object this field that was not seen.
}

var (
	goBuiltins = wordSet("append cap clear close complex copy delete imag len make max min new panic print println real recover " +
		"any bool byte comparable complex64 complex128 error float32 float64 int int8 int16 int32 int64 rune string uint uint8 uint16 uint32 uint64 uintptr nil true false iota")
	pythonValues = wordSet("bool bytearray bytes complex dict float frozenset int list memoryview object open range set str tuple print input len repr format hex bin ord chr abs round pow divmod hash id isinstance issubclass " +
		"Exception ValueError TypeError KeyError RuntimeError OSError")
	scriptValues = wordSet("string number boolean bigint symbol void never String Number Boolean BigInt Symbol Buffer ArrayBuffer Uint8Array Uint16Array Uint32Array Int8Array Int16Array Int32Array DataView " +
		"Date RegExp Math JSON Error TextEncoder TextDecoder URL URLSearchParams Blob console crypto performance Intl CryptoKey SubtleCrypto parseInt parseFloat btoa atob")
	scriptGlobals = wordSet("window self globalThis global document navigator location history process require setTimeout setInterval clearTimeout clearInterval setImmediate queueMicrotask fetch structuredClone " +
		"Promise Object Array Map Set WeakMap WeakSet WeakRef Reflect Function Response Request Headers FormData File FileReader WebSocket Worker EventSource EventTarget Event XMLHttpRequest AbortController Proxy Iterator " +
		"encodeURIComponent decodeURIComponent encodeURI decodeURI isNaN isFinite alert confirm prompt requestAnimationFrame describe it test expect jest vi beforeEach afterEach beforeAll afterAll jQuery $")
	wholeScript = wordSet("window self globalThis global")
	// These give an object that stands for another one.
	standsFor    = wordSet("Proxy LocalProxy LazyObject SimpleLazyObject Mock MagicMock SimpleNamespace Namespace")
	csharpValues = wordSet("string String int long short byte sbyte uint ulong ushort char bool decimal double float DateTime DateTimeOffset TimeSpan Guid Convert BitConverter Encoding Math Console File Path Directory " +
		"RSA RSACng RSACryptoServiceProvider RSAOpenSsl DSA DSACng ECDsa ECDsaCng ECDiffieHellman ECDiffieHellmanCng Aes AesGcm AesCcm AesManaged TripleDES DES RC2 Rijndael RijndaelManaged MD5 SHA1 SHA256 SHA384 SHA512 " +
		"SHA3_256 SHA3_384 SHA3_512 HMAC HMACMD5 HMACSHA1 HMACSHA256 HMACSHA384 HMACSHA512 HashAlgorithm SymmetricAlgorithm AsymmetricAlgorithm KeyedHashAlgorithm IncrementalHash RandomNumberGenerator Rfc2898DeriveBytes " +
		"CryptographicOperations ProtectedData X509Certificate2 X509Certificate JsonSerializer Regex Stream StringBuilder")
	csharpOpen    = wordSet("var dynamic object Object")
	csharpHolders = wordSet("StrongBox Lazy IOptions IOptionsSnapshot IOptionsMonitor Task ValueTask Nullable ThreadLocal AsyncLocal KeyValuePair Tuple ValueTuple WeakReference")

	// givesBack are functions that give what was put into a list or a table.
	givesBack = wordSet("get pop popleft popitem setdefault values items copy __getitem__ __next__")

	// pythonLists are those of Python itself.
	pythonLists = wordSet("dict list set tuple frozenset next iter reversed sorted max min")

	// goShapes are interfaces of the standard library that a type of the project
	// can have.
	goShapes = wordSet("crypto.Signer crypto.Decrypter crypto.MessageSigner crypto.PrivateKey crypto.PublicKey crypto/cipher.AEAD crypto/cipher.Block crypto/cipher.BlockMode crypto/cipher.Stream crypto/elliptic.Curve hash.Hash hash.Hash32 hash.Hash64 hash.XOF " +
		"io.Reader io.Writer io.Closer io.Seeker io.ReadWriter io.ReadCloser io.WriteCloser io.ReadWriteCloser io.ReadSeeker io.WriterTo io.ReaderFrom io.ByteReader io.ByteWriter io.StringWriter io.ReaderAt io.WriterAt io/fs.FS io/fs.File " +
		"net.Conn net.Listener net.Addr net/http.Handler net/http.RoundTripper net/http.ResponseWriter net/http.FileSystem context.Context fmt.Stringer fmt.Formatter sort.Interface encoding.TextMarshaler encoding.TextUnmarshaler " +
		"encoding.BinaryMarshaler encoding.BinaryUnmarshaler encoding/json.Marshaler encoding/json.Unmarshaler database/sql/driver.Valuer log/slog.Handler math/rand.Source")

	// These give back what a program put into them, or call its functions.
	goHolders     = wordSet("cmp unique weak sync sync/atomic slices maps iter reflect context plugin container/list container/heap container/ring")
	scriptHolders = wordSet("async_hooks util module vm events worker_threads domain")

	scriptClosed = wordSet("crypto-js node-forge jsonwebtoken jose tweetnacl elliptic bcrypt bcryptjs argon2 sjcl openpgp md5 sha1 hash.js jsrsasign secp256k1 mlkem")
	pythonClosed = wordSet("hashlib hmac ssl secrets os sys io re json base64 binascii struct time datetime pathlib logging subprocess socket urllib http email zlib gzip bz2 lzma csv sqlite3 string textwrap uuid tempfile " +
		"shutil argparse configparser platform math decimal random getpass " +
		"cryptography Crypto Cryptodome jwt jose nacl OpenSSL paramiko ecdsa rsa M2Crypto bcrypt argon2 passlib jwcrypto asn1crypto pyasn1 certifi")
)

// closedLibrary says if a library works for itself: what it gives back is
// never an object of the project.
func closedLibrary(language, place string) bool {
	switch language {
	case "go":
		first, _, _ := strings.Cut(place, "/")
		return !strings.Contains(first, ".") && !goHolders[place] || strings.HasPrefix(place, "golang.org/x/crypto/")
	case "python":
		first, _, _ := strings.Cut(place, ".")
		return pythonClosed[first]
	case "typescript":
		place = strings.TrimPrefix(place, "node:")
		return nodeModules[place] && !scriptHolders[place] || scriptClosed[place] || strings.HasPrefix(place, "@noble/") || strings.HasPrefix(place, "@stablelib/") || strings.HasPrefix(place, "@peculiar/")
	}
	return false
}
