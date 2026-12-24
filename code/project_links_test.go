// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The links of all files at once must say the same as the ways from one file.
func TestReachLinks(t *testing.T) {
	t.Parallel()
	for seed := range uint64(300) {
		random := rand.New(rand.NewPCG(seed, 1))
		count := 1 + random.IntN(90)
		ways := func(most int) [][]int32 {
			list := make([][]int32, count)
			for at := range list {
				list[at] = []int32{}
				for range random.IntN(most + 1) {
					if other := int32(random.IntN(count)); int(other) != at {
						list[at] = append(list[at], other)
					}
				}
				slices.Sort(list[at])
				list[at] = slices.Compact(list[at])
			}
			return list
		}
		uses, made := ways(1+int(seed%4)), ways(int(seed%3))
		reach := func() *projectReach {
			index := newProjectIndex()
			index.files = make([]indexedFile, count)
			r := &projectReach{index: index, more: func() bool { return true }, uses: uses, below: map[int][]int32{}, over: map[int][]int32{}}
			for at, list := range made {
				if len(list) != 0 {
					r.below[at] = list
				}
			}
			return r
		}
		together, alone := reach(), reach()
		alone.linked = true // Without a link, it follows the ways.
		for range 2 * count {
			at := random.IntN(count)
			got, want := together.usable(at), alone.usable(at)
			if got.wide == nil || want.wide != nil {
				t.Fatal("not the two ways that this test is for")
			}
			var files []int
			got.each(func(node int) bool { files = append(files, node); return true })
			if got.len() != want.len() || len(files) != want.len() {
				t.Fatalf("seed %d, file %d: %d files, %d in turn, want %d", seed, at, got.len(), len(files), want.len())
			}
			for node := range count {
				if got.has(node) != want.has(node) || got.first(node) != want.first(node) || slices.Contains(files, node) != want.has(node) {
					t.Fatalf("seed %d: from %d to %d is %t %t, want %t %t", seed, at, node, got.has(node), got.first(node), want.has(node), want.first(node))
				}
			}
		}
	}
}

func TestOpenOrder(t *testing.T) {
	t.Parallel()
	o := openOrder{times: map[int]int{}}
	for at := range 6 {
		o.add(at)
	}
	o.asked(5) // While it is open.
	o.asked(5)
	o.asked(4)
	var closed []int
	for range 6 {
		closed = append(closed, o.next())
	}
	if want := []int{3, 2, 1, 0, 4, 5}; !slices.Equal(closed, want) {
		t.Errorf("closed %v, want %v", closed, want)
	}
	for at := range 3 { // What was asked for before counts less than it did.
		o.add(at)
	}
	o.add(5)
	if first := o.next(); first != 2 {
		t.Errorf("closed %d first, want 2", first)
	}
}

// Files that are read before their turn must not change what is found.
func TestReadAhead(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"app/__init__.py": "",
		"app/keys.py":     "from cryptography.hazmat.primitives.asymmetric import rsa\nclass Keys:\n    def make(self, bits):\n        return rsa.generate_private_key(65537, bits)\n    def get(self, bits=3072):\n        return self.make(bits)\ndef update(bits):\n    return Keys().get(bits)\n",
	}
	sizes := []int{4096, 3072, 1024, 2048}
	for i := range 90 {
		files[fmt.Sprintf("app/part%02d.py", i)] = fmt.Sprintf("SIZE = %d\nfrom app.keys import Keys, update\nfrom app.part%02d import run as before\nclass Part%d(Keys):\n    def get(self, bits=SIZE):\n        return super().get(bits)\ndef run():\n    before()\n    Part%d().get()\n    return update(%d)\n", sizes[i%4], (i+1)%90, i, i, sizes[i%3])
	}
	files["app/broken.py"] = "from app.keys import update\nupdate(((\n"
	options := Defaults()
	options.ShowPaths = true
	tree := fstest.MapFS{}
	for name, content := range files {
		tree[name] = &fstest.MapFile{Data: []byte(content)}
	}
	list := func(ctx context.Context) string {
		run := engine.NewRun("code", "synthetic", "test")
		if err := ScanFS(ctx, tree, options, run); err != nil {
			t.Fatal(err)
		}
		return strings.Join(calledList(run), "\n")
	}
	want := list(context.WithValue(context.Background(), sourceScanWorkKey{}, &sourceScanWork{})) // One after the other.
	if !strings.Contains(want, "app/keys.py:4 RSA 1024 <- app/part02.py:9") || !strings.Contains(want, "app/keys.py:4 RSA 2048 <- app/part03.py:9") {
		t.Fatalf("the calls were not followed:\n%s", want)
	}
	for _, options.openBytes = range []int{0, 0, 0, 1, 5000, 50000} {
		if got := list(context.Background()); got != want {
			t.Fatalf("got\n%s\n\nwant\n%s", got, want)
		}
	}
}

// A file that no other one brings in, beside classes that are made from others.
func TestCallsBesideOtherClasses(t *testing.T) {
	t.Parallel()
	checkCalled(t, []calledCase{
		{"in Python", `
== a.py
from cryptography.hazmat.primitives.asymmetric import rsa
def make(bits):
    return rsa.generate_private_key(65537, bits)
make(1024)
== b.py
class Base:
    pass
== z.py
class Zed(Base):
    pass
`, "a.py:3 RSA 1024 <- a.py:4"},
		{"in JavaScript", `
== a.js
const crypto = require('crypto');
function make(bits) { return crypto.generateKeyPairSync('rsa', { modulusLength: bits }); }
make(1024);
== b.js
class Base {}
== z.js
class Zed extends Base {}
`, "a.js:2 RSA 1024 <- a.js:3"},
		{"a result that is kept, in a file that was closed", `
== a0.js
import { make } from './z';
make(4096);
== b.js
import { give } from './z';
const table = { a: give() };
start(table);
== c.js
import { make } from './z';
make(4096);
== z.js
import crypto from 'crypto';
export function make(bits) { return crypto.generateKeyPairSync('rsa', { modulusLength: bits }); }
export function give() { return make; }
`, "z.js:2 RSA\nz.js:2 RSA 4096 <- a0.js:2 c.js:2"},
	})
}

// Without time, what is left out is said, and nothing goes wrong.
func TestCallsWithoutTime(t *testing.T) {
	t.Parallel()
	tree := fstest.MapFS{"keys.py": &fstest.MapFile{Data: []byte("from cryptography.hazmat.primitives.asymmetric import rsa\nclass Keys:\n    def __init__(self, bits):\n        self.bits = bits\n    def make(self):\n        return rsa.generate_private_key(65537, self.bits)\n")}}
	for i := range 400 {
		tree[fmt.Sprintf("part%d.py", i)] = &fstest.MapFile{Data: []byte(strings.Repeat("from keys import Keys\ndef run(size):\n    one = Keys(size)\n    one.bits = 1024\n    one.make()\n", 40))}
	}
	for wait := time.Duration(0); wait < 200*time.Millisecond; wait += 5 * time.Millisecond {
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		run := engine.NewRun("code", "synthetic", "test")
		if err := ScanFS(ctx, tree, Defaults(), run); err != nil {
			t.Fatal(err)
		}
		cancel()
	}
}
