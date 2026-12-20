// SPDX-License-Identifier: Apache-2.0

package container

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/code"
	"github.com/cybrsoldier/quantum-check/engine"
)

type entry struct {
	name, text string
	kind       byte
	link       string
}

func file(name, text string) entry { return entry{name: name, text: text} }
func folder(name string) entry     { return entry{name: name, kind: tar.TypeDir} }
func symlink(name, to string) entry {
	return entry{name: name, kind: tar.TypeSymlink, link: to}
}
func hardlink(name, to string) entry { return entry{name: name, kind: tar.TypeLink, link: to} }

func pack(t testing.TB, entries ...entry) []byte {
	t.Helper()
	var out bytes.Buffer
	writer := tar.NewWriter(&out)
	for _, one := range entries {
		kind := one.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		if err := writer.WriteHeader(&tar.Header{Name: one.name, Typeflag: kind, Linkname: one.link, Size: int64(len(one.text)), Mode: 0o644}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(one.text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func squeeze(t testing.TB, data []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	writer := gzip.NewWriter(&out)
	if _, err := writer.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func write(t testing.TB, name string, data []byte) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

// saved makes a file in the older form of docker save.
func saved(t testing.TB, layers ...[]byte) string {
	t.Helper()
	entries := []entry{}
	var names []string
	for i, layer := range layers {
		names = append(names, fmt.Sprintf("layer%d/layer.tar", i))
		entries = append(entries, file(names[i], string(layer)))
	}
	list, _ := json.Marshal([]map[string]any{{"Config": "c.json", "RepoTags": []string{"shop:1"}, "Layers": names}})
	return write(t, filepath.Join(t.TempDir(), "image.tar"), pack(t, append(entries, file("manifest.json", string(list)))...))
}

type layout struct {
	t      testing.TB
	folder string
}

func newLayout(t testing.TB) layout {
	out := layout{t, t.TempDir()}
	write(t, filepath.Join(out.folder, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`))
	return out
}

func (l layout) blob(data []byte) string {
	sum := sha256.Sum256(data)
	name := hex.EncodeToString(sum[:])
	write(l.t, filepath.Join(l.folder, "blobs", "sha256", name), data)
	return "sha256:" + name
}

func (l layout) manifest(layers ...[]byte) string {
	var list []map[string]any
	for _, layer := range layers {
		list = append(list, map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": l.blob(layer), "size": len(layer)})
	}
	data, _ := json.Marshal(map[string]any{"schemaVersion": 2, "layers": list})
	return l.blob(data)
}

func (l layout) index(manifests ...map[string]any) {
	data, _ := json.Marshal(map[string]any{"schemaVersion": 2, "manifests": manifests})
	write(l.t, filepath.Join(l.folder, "index.json"), data)
}

func check(t testing.TB, place string, change func(*Limits, *code.Options)) *engine.Run {
	t.Helper()
	limits, options := DefaultLimits(), Defaults()
	options.ShowPaths = true
	if change != nil {
		change(&limits, &options)
	}
	run := engine.NewRun("image", "container image", "test")
	if _, err := Scan(context.Background(), place, "", limits, options, run); err != nil {
		t.Fatal(err)
	}
	return run
}

func places(run *engine.Run) []string {
	var out []string
	for _, item := range run.Observations {
		out = append(out, item.Locator)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func gaps(run *engine.Run) string {
	var out []string
	for _, gap := range run.Coverage.Skipped {
		out = append(out, gap.Locator+": "+gap.Reason)
	}
	return strings.Join(out, "\n")
}

const weak = "import hashlib\nhashlib.md5(b'x')\n"

func TestLayersAreJoinedAsTheStandardSays(t *testing.T) {
	for name, sample := range map[string]struct {
		layers [][]entry
		want   string
	}{
		"plain": {[][]entry{{folder("app/"), file("app/a.py", weak)}}, "app/a.py"},
		"names with a dot or a slash before them": {[][]entry{{file("./app/a.py", weak), file("/app/b.py", weak)}}, "app/a.py app/b.py"},
		"a later layer replaces a file":           {[][]entry{{file("app/a.py", weak)}, {file("app/a.py", "print(1)\n")}}, ""},
		"whiteout of a file":                      {[][]entry{{file("app/a.py", weak), file("app/b.py", weak)}, {file("app/.wh.a.py", "")}}, "app/b.py"},
		"whiteout of a folder":                    {[][]entry{{file("app/x/a.py", weak), file("b.py", weak)}, {file("app/.wh.x", "")}}, "b.py"},
		"whiteout only hides lower layers":        {[][]entry{{file("app/a.py", weak)}, {file("app/a.py", weak), file("app/.wh.a.py", "")}}, "app/a.py"},
		"opaque folder, marker last":              {[][]entry{{file("a/b/c/bar.py", weak)}, {folder("a/b/c"), file("a/b/c/foo.py", weak), file("a/.wh..wh..opq", "")}}, "a/b/c/foo.py"},
		"opaque folder, marker first":             {[][]entry{{file("a/b/bar.py", weak)}, {file("a/.wh..wh..opq", ""), file("a/b/foo.py", weak)}}, "a/b/foo.py"},
		"folder deleted and made again":           {[][]entry{{file("a/old.py", weak)}, {file(".wh.a", ""), file("a/new.py", weak)}}, "a/new.py"},
		"a file takes the place of a folder":      {[][]entry{{file("a/old.py", weak)}, {file("a", "x")}}, ""},
		"a folder takes the place of a file":      {[][]entry{{file("a", "x")}, {file("a/new.py", weak)}}, "a/new.py"},
		"through a link to a folder":              {[][]entry{{folder("real"), symlink("app", "real")}, {file("app/a.py", weak)}}, "real/a.py"},
		"through a link from the top":             {[][]entry{{folder("srv/real"), symlink("srv/app", "/srv/real")}, {file("srv/app/a.py", weak)}}, "srv/real/a.py"},
		"whiteout through a link":                 {[][]entry{{file("real/a.py", weak), symlink("app", "real")}, {file("app/.wh.a.py", "")}}, ""},
		"hard link":                               {[][]entry{{file("app/a.py", weak), hardlink("app/b.py", "app/a.py")}}, "app/a.py app/b.py"},
		"hard link to a lower layer":              {[][]entry{{file("app/a.py", weak)}, {hardlink("app/b.py", "app/a.py"), file("app/.wh.a.py", "")}}, "app/b.py"},
		"a link is not a second file":             {[][]entry{{file("app/a.py", weak), symlink("app/b.py", "a.py")}}, "app/a.py"},
	} {
		t.Run(name, func(t *testing.T) {
			var plain, small [][]byte
			for _, layer := range sample.layers {
				data := pack(t, layer...)
				plain, small = append(plain, data), append(small, squeeze(t, data))
			}
			box := newLayout(t)
			box.index(map[string]any{"digest": box.manifest(small...)})
			whole := saved(t, plain...)
			data, err := os.ReadFile(whole)
			if err != nil {
				t.Fatal(err)
			}
			for form, place := range map[string]string{"docker save": whole, "docker save and gzip": write(t, filepath.Join(t.TempDir(), "image.tar.gz"), squeeze(t, data)), "OCI folder": box.folder} {
				run := check(t, place, nil)
				if got := strings.Join(places(run), " "); got != sample.want {
					t.Errorf("%s: found %q, want %q", form, got, sample.want)
				}
				if text := gaps(run); sample.want != "" && text != "" {
					t.Errorf("%s: gaps %s", form, text)
				}
			}
		})
	}
}

func TestChoiceOfImage(t *testing.T) {
	box := newLayout(t)
	platform := func(os, arch string) map[string]string { return map[string]string{"os": os, "architecture": arch} }
	arm, amd := box.manifest(squeeze(t, pack(t, file("arm.py", weak)))), box.manifest(squeeze(t, pack(t, file("amd.py", weak))))
	inner, _ := json.Marshal(map[string]any{"manifests": []map[string]any{
		{"digest": arm, "platform": platform("linux", "arm64")}, {"digest": amd, "platform": platform("linux", "amd64")},
		{"digest": "sha256:" + strings.Repeat("0", 64), "platform": platform("linux", "s390x")},
		{"digest": "sha256:" + strings.Repeat("1", 64), "platform": platform("unknown", "unknown"), "annotations": map[string]string{"vnd.docker.reference.type": "attestation-manifest"}},
	}})
	box.index(map[string]any{"digest": box.blob(inner), "annotations": map[string]string{"org.opencontainers.image.ref.name": "shop"}})
	run := engine.NewRun("image", "container image", "test")
	options := Defaults()
	options.ShowPaths = true
	notes, err := Scan(context.Background(), box.folder, "", DefaultLimits(), options, run)
	if err != nil || strings.Join(places(run), " ") != "arm.py" || !strings.Contains(gaps(run), "holds 2 images") || len(notes) != 1 || !strings.Contains(notes[0], "shop linux/amd64") {
		t.Errorf("without a choice: %v %v %s %q", err, places(run), gaps(run), notes)
	}
	if !slices.ContainsFunc(run.Limitations, func(text string) bool { return strings.Contains(text, "names 1 more images") }) {
		t.Errorf("the missing platform is not named: %q", run.Limitations)
	}
	run = engine.NewRun("image", "container image", "test")
	if _, err := Scan(context.Background(), box.folder, "linux/amd64", DefaultLimits(), options, run); err != nil || strings.Join(places(run), " ") != "amd.py" || gaps(run) != "" {
		t.Errorf("amd64: %v %v %s", err, places(run), gaps(run))
	}
	var wrong ChoiceError
	if _, err := Scan(context.Background(), box.folder, "mars", DefaultLimits(), options, run); !errors.As(err, &wrong) || len(wrong.Images) != 2 {
		t.Errorf("a wrong choice gave %v", err)
	}
}

func certificate(t testing.TB, name string, authority bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	form := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(9000 * time.Hour), IsCA: authority, BasicConstraintsValid: true}
	data, err := x509.CreateCertificate(rand.Reader, form, form, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: data}))
}

func TestWholeSystem(t *testing.T) {
	one, two, server := certificate(t, "Lab Root 1", true), certificate(t, "Lab Root 2", true), certificate(t, "shop.example", false)
	place := saved(t, pack(t,
		file("etc/ssl/certs/ca-certificates.crt", one+two), file("usr/share/ca-certificates/lab/one.crt", one),
		file("etc/ssl/certs/shop.pem", server), file("srv/ca.crt", one),
		file("usr/lib/python3/dist-packages/lib.py", weak), file("usr/local/lib/python3.13/site-packages/x.py", weak), file("app/a.py", weak),
		file("app/server.key", "-----BEGIN "+"PRIVATE KEY-----\nnot a key, only synthetic text\n-----END "+"PRIVATE KEY-----\n"),
		file("usr/share/doc/secret-notes", "x"), file("app/node_modules/a/a.js", "require('crypto').createHash('md5')"),
		file("var/lib/dpkg/status", "Package: libssl3\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u2\nDescription: a\n b\n\n"+
			"Package: openssl\nStatus: deinstall ok config-files\nVersion: 1\n\nPackage: shop-internal\nStatus: install ok installed\nVersion: 1\n\n"+
			"Package: openssh-server\nStatus: install ok installed\nVersion: 1:9.2p1-2+deb12u3\n\nPackage: libssl-dev\nStatus: install ok installed\nVersion: 3\n"),
	))
	run := check(t, place, nil)
	want := "app/a.py app/server.key etc/ssl/certs/shop.pem srv/ca.crt usr/lib/python3/dist-packages/lib.py usr/local/lib/python3.13/site-packages/x.py var/lib/dpkg/status"
	if run.SchemaVersion == "" || strings.ReplaceAll(strings.Join(places(run), " "), engine.Locator("app/server.key", true), "app/server.key") != want {
		// The name of a key file is hidden, as in a folder.
		got := places(run)
		if len(got) != 7 || slices.Contains(got, "app/server.key") {
			t.Errorf("found %q", got)
		}
	}
	packages := map[string]string{}
	for _, item := range run.Observations {
		if item.Package != "" {
			packages[item.Package] = item.Version
		}
		if strings.HasPrefix(item.Locator, "usr/") && item.Context != "vendored" || item.Locator == "app/a.py" && item.Context != "" {
			t.Errorf("%s has the context %q", item.Locator, item.Context)
		}
	}
	if len(packages) != 2 || packages["libssl3"] != "3.0.11-1~deb12u2" || packages["openssh-server"] != "1:9.2p1-2+deb12u3" {
		t.Errorf("packages %v", packages)
	}
	if text := gaps(run); text != "" {
		t.Errorf("gaps %s", text)
	}
	notes := strings.Join(run.Limitations, "\n")
	for _, part := range []string{"trusts 2 certificate authorities (2 ECC)", "1 files or folders in system folders", "Java archives"} {
		if !strings.Contains(notes, part) {
			t.Errorf("no note says %q in:\n%s", part, notes)
		}
	}
	listed := check(t, place, func(_ *Limits, options *code.Options) { options.TrustStore = true })
	if len(listed.Observations) != len(run.Observations)+3 {
		t.Errorf("with the authorities there are %d findings, without %d", len(listed.Observations), len(run.Observations))
	}
}

func TestOtherPackageLists(t *testing.T) {
	apk := check(t, saved(t, pack(t, file("lib/apk/db/installed", "C:Q1\nP:libcrypto3\nV:3.5.4-r0\n\nP:musl\nV:1\n\nP:openssh\nV:10.2_p1-r0\n"))), nil)
	if len(apk.Observations) != 2 || apk.Observations[0].Version != "3.5.4-r0" || apk.Observations[1].Version != "10.2_p1-r0" || apk.Status(true) != 0 {
		t.Errorf("Alpine: %+v %s", apk.Observations, gaps(apk))
	}
	small := check(t, saved(t, pack(t, file("var/lib/dpkg/status.d/libssl3t64", "Package: libssl3t64\nVersion: 3.5.1-1\n"), file("var/lib/dpkg/status.d/libssl3t64.md5sums", "Package: openssl\nVersion: 1\n"))), nil)
	if len(small.Observations) != 1 || small.Observations[0].Package != "libssl3t64" {
		t.Errorf("distroless: %+v", small.Observations)
	}
	rpm := check(t, saved(t, pack(t, file("usr/lib/sysimage/rpm/rpmdb.sqlite", "x"), file("app/a.py", weak))), nil)
	if !strings.Contains(gaps(rpm), "RPM is not read") || rpm.Status(false) != 2 {
		t.Errorf("RPM: %s", gaps(rpm))
	}
	odd := check(t, saved(t, pack(t, file("lib/apk/db/installed", "P:openssl\nV:`rm`\n"))), nil)
	if len(odd.Observations) != 1 || odd.Observations[0].Version != "" {
		t.Errorf("odd version: %+v", odd.Observations)
	}
}

func TestDamagedLayersAreGaps(t *testing.T) {
	top := pack(t, file("top.py", weak))
	for name, sample := range map[string]struct {
		layer []byte
		want  string
	}{
		"zstd":       {append([]byte{0x28, 0xb5, 0x2f, 0xfd}, make([]byte, 600)...), "layer 1 of 2: the layer is packed with zstd"},
		"no archive": {bytes.Repeat([]byte("x"), 2048), "layer 1 of 2: the layer is damaged"},
		"cut":        {squeeze(t, pack(t, file("a.py", weak), file("b.py", strings.Repeat("x", 9000))))[:60], "layer 1 of 2: the layer is damaged"},
	} {
		run := check(t, saved(t, sample.layer, top), nil)
		if text := gaps(run); !strings.Contains(text, sample.want) || !slices.Contains(places(run), "top.py") || run.Status(false) != 2 {
			t.Errorf("%s: %v with the gaps %s", name, places(run), text)
		}
	}
	box := newLayout(t)
	good := pack(t, file("a.py", weak))
	box.index(map[string]any{"digest": box.manifest(good, top)})
	sum := sha256.Sum256(good)
	write(t, filepath.Join(box.folder, "blobs", "sha256", hex.EncodeToString(sum[:])), pack(t, file("b.py", weak)))
	if text := gaps(check(t, box.folder, nil)); !strings.Contains(text, "does not match its digest") {
		t.Errorf("changed layer: %s", text)
	}
	if err := os.Remove(filepath.Join(box.folder, "blobs", "sha256", hex.EncodeToString(sum[:]))); err != nil {
		t.Fatal(err)
	}
	if text := gaps(check(t, box.folder, nil)); !strings.Contains(text, "1 of 2 layers: they are not in the file") {
		t.Errorf("missing layer: %s", text)
	}
}

func TestHostileNames(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside")
	write(t, filepath.Join(outside, "o.py"), []byte(weak))
	run := check(t, saved(t, pack(t,
		file("../../up.py", weak), file("app/../../x.py", weak), symlink("out", outside), file("out/in.py", weak),
		symlink("up", "../../.."), file("up/top.py", weak), symlink("round", "round"), file("round/r.py", weak),
		symlink("m", "n"), symlink("n", "m"), file("m/r.py", weak), hardlink("gone.py", "nothing.py"), hardlink("dir.py", "../.."),
		file(strings.Repeat("d/", 2100)+"deep.py", weak), entry{name: "dev/null", kind: tar.TypeChar}, entry{name: "pipe.py", kind: tar.TypeFifo},
		file(".wh.", ""), file("a/.wh..", ""), folder("/"), file("ok.py", weak), file("\xff\xfe.py", weak),
	)), nil)
	got := strings.Join(places(run), " ")
	for _, want := range []string{"ok.py", "top.py"} {
		if !slices.Contains(places(run), want) {
			t.Errorf("%s is missing in %s", want, got)
		}
	}
	if strings.Contains(got, "o.py") || strings.Contains(got, "r.py") || strings.Contains(got, "up.py") || strings.Contains(got, "pipe") {
		t.Errorf("found %s", got)
	}
	if text := gaps(run); !strings.Contains(text, "5 names in the layers") || !strings.Contains(text, "2 hard links") {
		t.Errorf("gaps: %s", text)
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 1 {
		t.Errorf("something was written outside: %v %v", entries, err)
	}
}

func TestLimitsAreGaps(t *testing.T) {
	place := saved(t, squeeze(t, pack(t, file("a.py", weak), file("big.bin", strings.Repeat("\x00", 4<<20)), file("b.py", weak))), pack(t, file("c.py", weak)))
	for name, sample := range map[string]struct {
		change func(*Limits, *code.Options)
		want   string
	}{
		"bytes":   {func(l *Limits, _ *code.Options) { l.MaxBytes = 1 << 20 }, "size limit for unpacked layers"},
		"entries": {func(l *Limits, _ *code.Options) { l.MaxEntries = 2 }, "limit for files in layers"},
		"total":   {func(_ *Limits, o *code.Options) { o.MaxTotalBytes = int64(len(weak)) + 1 }, "--max-total-bytes"},
	} {
		run := check(t, place, sample.change)
		if text := gaps(run); !strings.Contains(text, sample.want) || !slices.Contains(places(run), "a.py") || run.Status(false) != 2 {
			t.Errorf("%s: %v with the gaps %s", name, places(run), text)
		}
	}
	large := check(t, place, func(_ *Limits, o *code.Options) { o.MaxFileBytes = 10 })
	if text := gaps(large); strings.Count(text, "available byte budget") != 3 {
		t.Errorf("large files: %s", text)
	}
	ctx, stop := context.WithCancel(context.Background())
	stop()
	run := engine.NewRun("image", "container image", "test")
	if _, err := Scan(ctx, place, "", DefaultLimits(), Defaults(), run); err != nil || !strings.Contains(gaps(run), "deadline") {
		t.Errorf("no time: %v %s", err, gaps(run))
	}
}

// One small layer can ask for very many folders.
func TestFoldersOnTheWayCount(t *testing.T) {
	var entries []entry
	for i := range 40 {
		entries = append(entries, file(fmt.Sprintf("%d/%sx", i, strings.Repeat("d/", 1000)), ""))
	}
	run := check(t, saved(t, pack(t, entries...)), func(l *Limits, _ *code.Options) { l.MaxEntries = 5000 })
	if !strings.Contains(gaps(run), "limit for files in layers") {
		t.Errorf("gaps: %s", gaps(run))
	}
}

func TestWhatIsNoImage(t *testing.T) {
	folder := t.TempDir()
	for name, place := range map[string]string{
		"missing": filepath.Join(folder, "nothing"), "empty folder": folder,
		"empty file": write(t, filepath.Join(folder, "a"), nil), "text": write(t, filepath.Join(folder, "b"), []byte(strings.Repeat("no image ", 200))),
		"another archive": write(t, filepath.Join(folder, "c"), pack(t, file("a.py", weak))),
		"broken gzip":     write(t, filepath.Join(folder, "d"), []byte{0x1f, 0x8b, 1, 2, 3}),
		"broken list":     write(t, filepath.Join(folder, "e"), pack(t, file("manifest.json", "{"), file("index.json", "["))),
	} {
		if _, err := Scan(context.Background(), place, "", DefaultLimits(), Defaults(), engine.NewRun("image", "x", "test")); !errors.Is(err, ErrNoImage) && !errors.Is(err, ErrUnreadable) {
			t.Errorf("%s gave %v", name, err)
		}
	}
}

// The last blob of a large compressed archive is far from its start.
func TestFarBlob(t *testing.T) {
	data := make([]byte, 150<<20)
	copy(data[len(data)-4:], "last")
	far := &later{ctx: context.Background(), input: bytes.NewReader(data), skip: int64(len(data) - 4), left: 4}
	if got, err := io.ReadAll(bufio.NewReader(far)); err != nil || string(got) != "last" {
		t.Errorf("read %q %v", got, err)
	}
}

func TestLimitBeforeTheListOfTheImage(t *testing.T) {
	data, err := os.ReadFile(saved(t, pack(t, file("a.bin", strings.Repeat("x", 1<<20)))))
	if err != nil {
		t.Fatal(err)
	}
	place := write(t, filepath.Join(t.TempDir(), "image.tar.gz"), squeeze(t, data))
	limits := Limits{MaxBytes: 1 << 16, MaxEntries: 10}
	if _, err := Scan(context.Background(), place, "", limits, Defaults(), engine.NewRun("image", "x", "test")); !errors.Is(err, ErrTooLarge) {
		t.Errorf("gave %v", err)
	}
}

func FuzzImage(f *testing.F) {
	data, err := os.ReadFile(saved(f, squeeze(f, pack(f, file("a.py", weak), symlink("b", "a.py"))), pack(f, file(".wh.a.py", ""))))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Fuzz(func(t *testing.T, data []byte) {
		place := write(t, filepath.Join(t.TempDir(), "image.tar"), data)
		limits := Limits{MaxBytes: 1 << 20, MaxEntries: 1000}
		Scan(context.Background(), place, "", limits, Defaults(), engine.NewRun("image", "x", "test"))
	})
}

// What hides a layer hides it for good, however often it is said.
func TestManyMarksInOneLayer(t *testing.T) {
	var below, top []entry
	for i := range 4000 {
		below = append(below, file(fmt.Sprintf("app/%d.txt", i), "x"))
		top = append(top, file("app/.wh..wh..opq", ""))
	}
	top = append(top, file("app/new.py", weak), file("app/.wh..wh..opq", ""))
	started := time.Now()
	run := check(t, saved(t, pack(t, append(below, file("app/old.py", weak))...), pack(t, top...)), nil)
	if got := places(run); len(got) != 1 || got[0] != "app/new.py" {
		t.Errorf("got %v", got)
	}
	if spent := time.Since(started); spent > 20*time.Second {
		t.Errorf("it took %s", spent)
	}
}

// The files of an image are not ours, so a list in it hides nothing.
func TestIgnoreFileOfTheImage(t *testing.T) {
	run := check(t, saved(t, pack(t, file(".quantum-check-ignore", "*.py\n"), file("a.py", weak))), nil)
	if len(run.Observations) != 1 || run.Observations[0].Ignored {
		t.Errorf("got %+v", run.Observations)
	}
}

func TestChangedListOfTheImage(t *testing.T) {
	box := newLayout(t)
	name := box.manifest(pack(t, file("a.py", weak)))
	other := box.manifest(pack(t, file("b.py", weak)))
	data, err := os.ReadFile(filepath.Join(box.folder, "blobs", "sha256", strings.TrimPrefix(other, "sha256:")))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(box.folder, "blobs", "sha256", strings.TrimPrefix(name, "sha256:")), data)
	box.index(map[string]any{"digest": name})
	if text := gaps(check(t, box.folder, nil)); !strings.Contains(text, "1 lists of the image: the content does not match its digest") {
		t.Errorf("gaps are %s", text)
	}
}

func TestNamesOfAnImage(t *testing.T) {
	for name, choices := range map[string][]string{
		"localhost:5000/shop:1.2":       {"1.2", "localhost:5000/shop:1.2"},
		"docker.io/library/alpine:3.20": {"3.20", "alpine:3.20", "library/alpine:3.20"},
		"shop:latest":                   {"shop", "latest"},
	} {
		for _, choice := range choices {
			if !(picture{names: []string{name}}).is(choice) {
				t.Errorf("%s is not %s", choice, name)
			}
		}
		if one := (picture{names: []string{name}}); one.is("5000/shop:1.2") || one.is("other") {
			t.Errorf("%s has another name", name)
		}
	}
}

// A damaged list of one platform is a gap, and not an image that is absent.
func TestDamagedListOfTheImage(t *testing.T) {
	box := newLayout(t)
	broken, good := box.manifest(pack(t, file("a.py", weak))), box.manifest(pack(t, file("b.py", weak)))
	write(t, filepath.Join(box.folder, "blobs", "sha256", strings.TrimPrefix(broken, "sha256:")), []byte("{"))
	box.index(map[string]any{"digest": broken}, map[string]any{"digest": good})
	if text := gaps(check(t, box.folder, nil)); !strings.Contains(text, "1 lists of the image") {
		t.Errorf("gaps are %s", text)
	}
}
