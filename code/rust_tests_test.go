// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestRustTestAttributes(t *testing.T) {
	for text, want := range map[string]bool{
		"test": true, " test ": true, "tokio::test": true, "tokio::test(flavor =  )": true, "actix_web :: test": true,
		"cfg(test)": true, "cfg( test )": true, "cfg(all(test, unix))": true, "cfg(all(unix, any(test)))": true, "cfg(any(all(test, unix), all(windows, test)))": true, "cfg(all(not(windows), test))": true, "cfg(all(any(unix, windows), test,))": true,
		"cfg(any(test, unix))": false, "cfg(not(test))": false, "cfg(any())": false, "cfg(all())": false, "cfg(any(test, feature =  ))": false, "cfg(not(not(test)))": false, "cfg(testing)": false, "cfg(any(not(test), test))": false,
		"cfg_attr(test, derive(Debug))": false, "cfg": false, "cfg()": false, "derive(test)": false, "tests": false, "allow(test)": false, "test_case": false, "cfg(target(test))": false, "": false, "cfg(any(test, unix)": false, "cfg(all(test)))) (": true,
	} {
		if got := rustTestAttribute([]byte(text)); got != want {
			t.Errorf("%q: %t", text, got)
		}
	}
}

// Each line that is only there in a test ends with T.
func TestRustTestParts(t *testing.T) {
	for name, text := range map[string]string{
		"a module": `
use md5::Md5;
fn a() { Md5::new(); }
#[cfg(test)] //T
mod tests { //T
    use super::*; //T
    #[test] //T
    fn one() { let a = "}"; } //T
    // } //T
    fn two<'a>(x: &'a str) -> char { '}' } //T
} //T
fn b() { Md5::new(); }`,
		"a block that a macro gets": `
macro_rules! make {
    ($name:ident, $t:ty, $body:block) => {
        #[cfg(test)] //T
        fn $name() -> $t $body //T

        pub fn one() { md5::Md5::new(); }
        #[cfg(test)] //T
        mod tests $body //T
        #[inline]
        fn two() { md5::Md5::new(); }
        #[cfg(test)] //T
        impl<$t> A<$t> for $name where $t: B $body //T
        $name!{ md5::Md5::new() }
        #[cfg(test)] //T
        fn $name $(<$t>)* (a: $t) -> [$t; 3] { //T
            md5::Md5::new(); //T
        } //T
        fn three() { md5::Md5::new(); }
        #[cfg(test)] //T
        impl $t for $name { //T
            a; //T
        } //T
        #[cfg(test)] //T
        const $name: $t = $body; //T
        fn four() { md5::Md5::new(); }
    };
}`,
		"a closure and a block": `
let make = |rng: &mut R, #[cfg(test)] seed: u8| {
    md5::Md5::new()
};
let more = |
    a: u8,
    #[cfg(test)] //T
    seed: u8| {
    md5::Md5::new()
};
#[cfg(test)] //T
const { assert!(1 < 2) } //T
md5::Md5::new();
#[cfg(test)] //T
const A: B = B { a: 1 }; //T
fn c() {}`,
		"items": `
#[test] //T
#[should_panic(expected = "]")] //T
fn a() //T
{ //T
} //T
#[tokio::test] //T
pub(crate) async fn b<T, U>(x: T, y: U) -> [u8; 3] where T: A, U: B { //T
    x; //T
} //T
#[cfg(test)] //T
const A: B = B { //T
    x: 1, //T
}.c( //T
    2); //T
const D: u8 = 1;
#[cfg(test)] //T
use a::{ //T
    b, //T
}; //T
use c::d;
#[cfg(test)] //T
mod other; //T
#[cfg(test)] //T
#[path = "x.rs"] //T
mod more; //T
#[cfg(all(test, feature = "a"))] //T
unsafe impl<T, U> A for B<T, U> { //T
    fn a() {} //T
} //T
#[cfg(any(test, feature = "a"))]
fn c() {
}
#[cfg(not(test))]
fn d() {
}`,
		"inside a type and a call": `
struct A {
    #[cfg(test)] //T
    pub a: u32, //T
    pub b: RsaPrivateKey,
}
fn a(#[cfg(test)] x: u32, y: u32) {
    let a = A {
        #[cfg(test)] //T
        a: call(1, //T
            2), //T
        b: RsaPrivateKey::new(1024),
    };
    match a {
        #[cfg(test)] //T
        B::C => 1, //T
        #[cfg(test)] //T
        B::D(x) => { //T
            2 //T
        } //T
        _ => Md5::new(),
    }
    #[cfg(test)] //T
    check(a, b); //T
    #[cfg(test)] //T
    { //T
        check(a, b); //T
    } //T
    Md5::new();
    #[cfg(test)] let b = 1; let c = Md5::new();
    let e = A { #[cfg(test)] a: 1, b: Md5::new() };
    #[cfg(test)] //T
    e //T
}
fn b() {}`,
		"between angle brackets": `
pub fn make<
    #[cfg(test)] //T
    const N: usize, //T
    #[cfg(not(test))] const N: usize,
>() { RsaPrivateKey::new(1024) }
pub fn other() { RsaPrivateKey::new(1024) }
pub struct Done;
struct A<#[cfg(test)] const N: usize = 3, const M: usize>{ a: u8 }
fn last<#[cfg(test)] T>() { RsaPrivateKey::new(1024) }
fn next() {}
#[cfg(test)] //T
const C: A = a::<B, C>(1); //T
#[cfg(test)] //T
static D: fn(u8) -> A<B, C> = a; //T
fn b() {}`,
		"a part of a macro": `
macro_rules! make {
    ($($test:item)*) => {
        #[cfg(test)] //T
        $($test)* //T
        pub fn new_key() { RsaPrivateKey::new(1024) }
        #[cfg(test)] //T
        $one //T
        pub fn old_key() { RsaPrivateKey::new(1024) }
        $(
            #[test] //T
            $(#[$attribute])* //T
            fn $name() $body //T
        )*
        #[cfg(test)] //T
        $(#[$attribute])* //T
        mod tests { //T
            fn a() {} //T
        } //T
        fn c() {}
    };
}`,
		"parts on one line": "\n#[test] fn a() {} #[test] fn b() {} fn c() {}\n#[test] fn a() {} //T\nfn d() {} #[test] fn a() {\n} //T\n",
		"the whole file": `//T
//! Helpers. //T
#![allow(dead_code)] //T
#![cfg(test)] //T
fn a() {} //T`,
		"too late for the whole file": `
fn a() {}
#![cfg(test)]
fn b() {}`,
		"a comment and a text": `
// #[cfg(test)]
fn a() {}
/* #[test] */ fn b() {}
const A: &str = "
#[cfg(test)]
"; fn c() {}
const B: &str = r#"#[cfg(test)]"#;
fn d() {}`,
		"in a choice": `
cfg_if! {
    if #[cfg(test)] {
        a(); //T
    } else {
        Md5::new();
    }
}`,
		"no end":              "\n#[test] //T\nfn a() {} //T\nfn b() {}\n#[cfg(test)]\nmod tests {\n fn c() {}\n",
		"an open attribute":   "\n#[test] //T\nfn a() {} //T\n#[cfg(test)\nfn b() {}\n",
		"a sign and no more":  "\n#[test] //T\nfn a() {} //T\n#",
		"nothing after it":    "\n#[test]\n",
		"Windows line breaks": "\r\n#[cfg(test)] //T\r\nmod tests { //T\r\n fn a() {} //T\r\n} //T\r\nfn b() {}\r\n",
		"a mark at the start": settingsBOM + "#[test] //T\nfn a() {} //T\nfn b() {}",
	} {
		parts := rustTests(context.Background(), []byte(text))
		for i, line := range strings.Split(text, "\n") {
			if got, want := inParts(parts, i+1), strings.HasSuffix(strings.TrimSuffix(line, "\r"), "//T"); got != want {
				t.Errorf("%s: line %d %q: %t", name, i+1, line, got)
			}
		}
	}
}

// A finding in such a part is listed as one in test code and does not count.
func TestRustTestsDoNotCount(t *testing.T) {
	const weak = "fn %s() { let a = md5::Md5::new(); }\n"
	call := func(name string) string { return fmt.Sprintf(weak, name) }
	run := scanFiles(t, map[string]string{
		"src/lib.rs":            "mod key;\nmod plain;\n#[cfg(test)]\nmod checks;\n#[cfg(test)]\npub(crate) mod both;\n#[cfg(feature = \"test\")]\nmod option;\n" + call("a") + "#[cfg(test)]\nmod tests {\n" + call("b") + "}\n",
		"src/key/mod.rs":        "#[cfg(test)]\n#[rustfmt::skip]\nmod try_key;\n" + call("c"),
		"src/key/try_key.rs":    call("d"),
		"src/checks.rs":         "mod helper;\n" + call("e"),
		"src/checks/helper.rs":  "mod deep;\n" + call("f"),
		"src/checks/deep.rs":    call("nobody_names_it"),
		"src/plain.rs":          "#[cfg(not(test))]\nmod real;\n" + call("g"),
		"src/plain/real.rs":     call("h"),
		"src/main.rs":           "mod both;\n" + call("i"),
		"src/both.rs":           call("j"),
		"src/option.rs":         call("k"),
		"src/checks/other/m.rs": call("l"),
	}, Defaults())
	var tests, counted []string
	options := Defaults()
	options.ShowPaths = true
	for _, item := range run.Observations {
		if item.Context == "test" {
			tests = append(tests, item.Locator+fmt.Sprint(item.Line))
		} else if item.Context == "" && run.Counts(item) {
			counted = append(counted, item.Locator+fmt.Sprint(item.Line))
		}
	}
	place := func(name string, line int) string { return engine.Locator(name, false) + fmt.Sprint(line) }
	wantTests := []string{place("src/lib.rs", 12), place("src/key/try_key.rs", 1), place("src/checks.rs", 2), place("src/checks/helper.rs", 2)}
	wantCounted := []string{place("src/lib.rs", 9), place("src/key/mod.rs", 4), place("src/checks/deep.rs", 1), place("src/plain.rs", 3), place("src/plain/real.rs", 1), place("src/main.rs", 2), place("src/both.rs", 1), place("src/option.rs", 1), place("src/checks/other/m.rs", 1)}
	for _, list := range [][]string{tests, counted, wantTests, wantCounted} {
		slices.Sort(list)
	}
	if !slices.Equal(tests, wantTests) {
		t.Errorf("in tests %q\nwant %q", tests, wantTests)
	}
	if !slices.Equal(counted, wantCounted) {
		t.Errorf("counted %q\nwant %q", counted, wantCounted)
	}
}

// A project can have more programs in one folder, each with its own modules.
func TestRustFilesOfMorePrograms(t *testing.T) {
	const weak = "fn a() { let a = md5::Md5::new(); }\n"
	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{
		"only a test":                        {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/other.rs": "fn a() {}\n"}, "test"},
		"a second program":                   {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/server.rs": "mod keys;\n"}, ""},
		"by its path":                        {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/server.rs": "#[path = \"keys.rs\"]\nmod other;\n"}, ""},
		"one of the same name":               {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/server.rs": "mod keys;\n", "src/server/keys.rs": "fn a() {}\n"}, "test"},
		"a second test":                      {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/server.rs": "#[cfg(test)]\nmod keys;\n"}, "test"},
		"a comment after the mark":           {map[string]string{"src/lib.rs": "#[cfg(test)] // Slow.\n// Known answers.\nmod keys;\n"}, "test"},
		"the mark is in a comment":           {map[string]string{"src/lib.rs": "#[allow(dead_code)] // no #[cfg(test)]\nmod keys;\n"}, ""},
		"another file with that name":        {map[string]string{"src/lib.rs": "#[cfg(test)]\n#[path = \"tests/keys.rs\"]\nmod keys;\n"}, ""},
		"both, one for each kind of run":     {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n#[cfg(not(test))]\nmod keys;\n"}, ""},
		"by its path from another folder":    {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/bin/server.rs": "#[path = \"../keys.rs\"]\nmod keys;\n"}, ""},
		"by its path from a folder of tests": {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "tests/all.rs": "#[path = \"../src/keys.rs\"]\nmod keys;\n"}, "test"},
		"by a path with a condition":         {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n#[cfg_attr(not(feature = \"hw\"), path = \"keys.rs\")]\nmod imp;\n"}, ""},
		"with include":                       {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/bin/server.rs": "include!(\"../keys.rs\");\n"}, ""},
		"with include and a longer path":     {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "app/a.rs": "include!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/src/keys.rs\"));\n"}, ""},
		"with include in a test":             {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/other.rs": "#[test]\nfn a() { include!(\"keys.rs\"); }\n"}, "test"},
		"in a macro":                         {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "cfg_if! { if #[cfg(not(test))] { mod keys; } }\n"}, ""},
		"with spaces":                        {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "pub (crate) mod\n  keys;\n"}, ""},
		"in a large file":                    {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "mod keys;\n" + strings.Repeat("// A long comment.\n", 70000)}, ""},
		"in a file that is ignored":          {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "mod keys;\n", IgnoreFile: "src/main.rs: not ours\n"}, ""},
		"in a module of a module":            {map[string]string{"src/lib.rs": "mod util {\n    #[cfg(test)]\n    mod keys;\n}\n"}, ""},
		"a test with a path":                 {map[string]string{"src/lib.rs": "#[cfg(test)]\n#[path = \"keys.rs\"]\nmod tests;\n"}, "test"},
		"a path before the mark":             {map[string]string{"src/lib.rs": "#[path = \"keys.rs\"]\n#[cfg(test)]\nmod tests;\n"}, "test"},
		"a path in a comment":                {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys; // path = \"keys.rs\"\n"}, "test"},
		"with include and parts of the name": {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "include!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/src/\", \"keys\", \".rs\"));\n"}, ""},
		"with include and a name in parts":   {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "include!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/src/ke\", \"ys.rs\"));\n"}, ""},
		"with include and a name not known":  {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "include!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/src/\", env!(\"WHICH\"), \".rs\"));\n"}, ""},
		"with include of another file":       {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "include!(concat!(env!(\"OUT_DIR\"), \"/bindings.rs\"));\n"}, "test"},
		"with include of no Rust file":       {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "include!(concat!(env!(\"OUT_DIR\"), \"/\", env!(\"WHICH\"), \".inc\"));\n"}, "test"},
		"with include and a comment":         {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "include!(\n // the keys; for the \"server\"\n \"keys.rs\"\n);\n"}, ""},
		"with include and spaces":            {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "include ! (\"keys.rs\");\n"}, ""},
		"with include in a macro":            {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "macro_rules! part { ($f:literal) => { include!($f); } }\npart!(\"keys.rs\");\n"}, ""},
		"with include by another name":       {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "use std::include as part;\npart!(\"keys.rs\");\n"}, ""},
		"in a list for a macro":              {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "macro_rules! mods { ($($n:ident),*) => { $(mod $n;)* } }\nmods!(keys);\n"}, ""},
		"a macro for tests":                  {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/other.rs": "macro_rules! mods { ($($n:ident),*) => { $(#[cfg(test)] mod $n;)* } }\nmods!(keys);\n"}, "test"},
		"a macro of another project":         {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "other/src/lib.rs": "macro_rules! mods { ($($n:ident),*) => { $(mod $n;)* } }\nmods!(a);\n"}, "test"},
		"a path that a macro gets":           {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "macro_rules! part { ($p:literal) => { #[path = $p] mod part; } }\npart!(\"keys.rs\");\n"}, ""},
		"a path with a code for a letter":    {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "#[path = \"k\\x65ys.rs\"] mod b;\n"}, ""},
		"a path after a comment":             {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "#[path = /* here */ r\"keys.rs\"] mod b;\n"}, ""},
		"with other capitals":                {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "mod Keys;\n"}, ""},
		"by a path with other capitals":      {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "#[path = \"Keys.rs\"] mod k;\n"}, ""},
		"a whole folder":                     {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/main.rs": "automod::dir!(\"src\");\n"}, ""},
	} {
		tc.files["src/keys.rs"] = weak
		found := false
		for _, item := range scanFiles(t, tc.files, Defaults()).Observations {
			if found = true; item.Context != tc.want {
				t.Errorf("%s: the context is %q", name, item.Context)
			}
		}
		if !found {
			t.Errorf("%s: nothing was found", name)
		}
	}
}

// Files that the product has although a test names them too, and those of a
// test although another project has a file with the same name.
func TestRustFilesOfTheProduct(t *testing.T) {
	const keys = "use rsa::RsaPrivateKey;\npub fn make() { let k = RsaPrivateKey::new(&mut rng, 1024); }\n"
	const program = keys + "fn main() { make(); }\n"
	for name, tc := range map[string]struct {
		files map[string]string
		file  string
		want  string
	}{
		"a program that a test also has": {map[string]string{"src/lib.rs": "#[cfg(test)]\n#[path = \"bin/keys.rs\"]\nmod keys;\n", "src/bin/keys.rs": program}, "src/bin/keys.rs", ""},
		"a program without a main":       {map[string]string{"src/lib.rs": "#[cfg(test)]\n#[path = \"bin/keys.rs\"]\nmod keys;\n", "src/bin/keys.rs": "start!(make);\n" + keys}, "src/bin/keys.rs", ""},
		"the build":                      {map[string]string{"src/lib.rs": "#[cfg(test)]\n#[path = \"../build.rs\"]\nmod build;\n", "build.rs": program}, "build.rs", ""},
		"a program of Cargo.toml":        {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod server;\n", "src/server.rs": keys + "#[tokio::main]\nasync fn main() { make(); }\n"}, "src/server.rs", ""},
		"a main in a test of the file":   {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod server;\n", "src/server.rs": keys + "#[cfg(test)]\nfn main() { make(); }\n"}, "src/server.rs", "test"},
		"a module in the same file":      {map[string]string{"src/main.rs": "mod util { pub mod keys; }\n", "src/lib.rs": "pub mod util;\n", "src/util/mod.rs": "#[cfg(test)]\nmod keys;\n", "src/util/keys.rs": keys}, "src/util/keys.rs", ""},
		"its folder":                     {map[string]string{"src/main.rs": "mod util { pub mod keys; }\n", "src/lib.rs": "pub mod util;\n", "src/util/mod.rs": "#[cfg(test)]\nmod keys;\n", "src/util/keys/mod.rs": keys}, "src/util/keys/mod.rs", ""},
		"a path in such a module":        {map[string]string{"src/main.rs": "mod util { #[path = \"keys.rs\"] pub mod k; }\n", "src/lib.rs": "pub mod util;\n", "src/util/mod.rs": "#[cfg(test)]\nmod keys;\n", "src/util/keys.rs": keys, "src/keys.rs": "\n"}, "src/util/keys.rs", ""},
		"the same name elsewhere":        {map[string]string{"a/src/lib.rs": "#[cfg(test)]\nmod vectors;\n", "a/src/vectors.rs": keys, "b/src/lib.rs": "include!(\"vectors.rs\");\n", "b/src/vectors.rs": "const A: u8 = 1;\n"}, "a/src/vectors.rs", "test"},
	} {
		found := false
		for _, item := range scanFiles(t, tc.files, Defaults()).Observations {
			if item.Locator != engine.Locator(tc.file, false) {
				continue
			}
			if found = true; item.Context != tc.want {
				t.Errorf("%s: the context is %q", name, item.Context)
			}
		}
		if !found {
			t.Errorf("%s: nothing was found", name)
		}
	}
}

// A check of a few files says the same about them as one of the whole folder.
func TestRustTestsOfListedFiles(t *testing.T) {
	const weak = "fn a() { let a = md5::Md5::new(); }\n"
	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{
		"only a test":     {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n"}, "test"},
		"by its path":     {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/bin/server.rs": "#[path = \"../keys.rs\"]\nmod keys;\n"}, ""},
		"from other code": {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "app/deep/er/a.rs": "include!(\"../../../src/keys.rs\");\n"}, ""},
		"from a test":     {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "tests/a.rs": "include!(\"../src/keys.rs\");\n"}, "test"},
		"in a large file": {map[string]string{"src/lib.rs": "#[cfg(test)]\nmod keys;\n", "src/bin/server.rs": strings.Repeat("// A long comment.\n", 70000) + "#[path = \"../keys.rs\"]\nmod keys;\n"}, ""},
	} {
		tc.files["src/keys.rs"] = weak
		for _, listed := range []bool{false, true} {
			options := Defaults()
			if listed {
				options.OnlyFiles = []string{"src/keys.rs"}
			}
			run := scanFiles(t, tc.files, options)
			if len(run.Observations) != 1 || run.Observations[0].Context != tc.want || len(run.Coverage.Skipped) != 0 {
				t.Errorf("%s, listed %t: %+v %v", name, listed, run.Observations, run.Coverage.Skipped)
			}
		}
	}
}

// Files that name each other very often take no long time.
func TestManyUsersOfRustFiles(t *testing.T) {
	modules := map[string]*rustBrings{}
	files, found := map[string][]string{}, newCrateModules(context.Background(), nil, func(string) ([]byte, bool) { return nil, false }, nil)
	for i := range 3000 {
		folder := fmt.Sprintf("a%d", i)
		files[folder] = []string{"k.rs", "mod.rs", "z.rs"}
		modules[folder+"/mod.rs"] = rustModulesIn(context.Background(), []byte("#[cfg(test)]\nmod k;\n#[cfg(test)]\nmod z;\n"))
		modules[folder+"/z.rs"] = rustModulesIn(context.Background(), []byte(strings.Repeat("path=\"no/k.rs\" ", 100)+"mod zz;"))
		modules[folder+"/k.rs"] = &rustBrings{}
	}
	found.list = func(folder string) []string { return files[folder] }
	for name, its := range modules {
		found.keep(name, its)
	}
	start := time.Now()
	for i := range 3000 {
		if !found.onlyInTests(fmt.Sprintf("a%d/k.rs", i)) {
			t.Fatalf("%d is not a test", i)
		}
	}
	if took := time.Since(start); took > timeFactor*2*time.Second {
		t.Errorf("it took %s", took)
	}
}

// Each file is asked once, however many ways lead to it.
func TestRustFilesInDeepFolders(t *testing.T) {
	files, place := map[string]string{"lib.rs": "#[cfg(test)]\nmod a;\n"}, "a"
	for range 30 {
		files[place+".rs"], files[place+"/mod.rs"] = "mod a;\n", "mod a;\n"
		place += "/a"
	}
	files[place+".rs"] = "fn a() { let a = md5::Md5::new(); }\n"
	asked := 0
	modules := newCrateModules(context.Background(), nil, func(name string) ([]byte, bool) {
		asked++
		content, found := files[name]
		return []byte(content), found
	}, func(string) []string { return nil })
	if !modules.onlyInTests(place+".rs") || asked > 1000 {
		t.Errorf("%d files were read", asked)
	}
}

// A name that a test has first does not hide the one in the product.
// ML-KEM in a test says nothing about the product beside it.
func TestNewMethodInRustTests(t *testing.T) {
	const product, test = "use ml_kem::{MlKem768, KemCore};\nfn a() { let s = x25519_dalek::EphemeralSecret::random_from_rng(r); }\n", "fn b() { MlKem768::generate(r); }\n"
	for text, want := range map[string]string{product + test: engine.Unknown, product + "#[cfg(test)]\nmod tests {\n" + test + "}\n": engine.AtRisk} {
		found := false
		for _, item := range scanFiles(t, map[string]string{"src/lib.rs": text}, Defaults()).Observations {
			if item.Algorithm == "X25519" {
				if found = true; item.Result != want {
					t.Errorf("%q gave %s", text, item.Result)
				}
			}
		}
		if !found {
			t.Errorf("%q: nothing was found", text)
		}
	}
}

func TestRustNamesInTestsAndProduct(t *testing.T) {
	const test, product = "#[cfg(test)]\nconst KNOWN: &[&str] = &[\"RS256\"];\n", "pub fn allowed(alg: &str) -> bool {\n    alg == \"RS256\"\n}\n"
	for text, want := range map[string]string{test + product: "4 ", product + test: "2 ", test: "2 test"} {
		var got []string
		for _, item := range scanFiles(t, map[string]string{"src/lib.rs": text}, Defaults()).Observations {
			got = append(got, fmt.Sprint(item.Line, " ", item.Context))
		}
		if strings.Join(got, ",") != want {
			t.Errorf("%q gave %q, want %q", text, got, want)
		}
	}
}

// The work grows with the size of the file, also when nothing has an end.
func TestRustTestsOfHostileFiles(t *testing.T) {
	const size = 1 << 20
	for _, part := range []string{"#[", "#[test]", "#[cfg(test)]{", "#![", "#[cfg(all(", "#[cfg(test)]fn a(){}", "#", "#[test]\n}", "#[cfg(test)]a,\n", "#[test]pub(", "#[test]default ", "#[test]$(", "#[test]$a ", "#[cfg(test)]const A<", "mod a;", "#[test]$(#)$(#[a])*", "#[[]\nmod a;", "]mod a;", ")mod a;", "include!(", "#[cfg(test)]mod a;", "#[test]|", "include!(a", "include!(concat!(", "path=", "path=\"a.rs\" ", "mod a{", "mod a{mod b;", "mod $a;", "#[test]fn a()$b ", "#[test]fn a()$(", "path=/*", "fn main("} {
		rustTests(context.Background(), []byte(strings.Repeat(part, size/len(part))))
		rustModulesIn(context.Background(), []byte(strings.Repeat(part, size/len(part))))
	}
	spaces, items := strings.Repeat(" ", size/2), strings.Repeat("#[test]fn a();", size/28) // One long line.
	start := time.Now()
	for _, text := range []string{spaces + items, items + spaces, items + spaces + items} {
		rustTests(context.Background(), []byte(text))
	}
	if took := time.Since(start); took > timeFactor*5*time.Second {
		t.Errorf("one long line took %s", took)
	}
	rustTestAttribute([]byte("cfg(" + strings.Repeat("all(", size/4) + "test" + strings.Repeat(")", size/4+1)))
}

func FuzzRustTests(f *testing.F) {
	for _, seed := range []string{"#[cfg(test)]\nmod tests { fn a() {} }", "#![cfg(test)]", "#[cfg(any(test, x))] a", "#[test]\r\nfn a();", "#[cfg(test)] mod a;"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, content []byte) {
		last := 0
		for _, part := range rustTests(context.Background(), content) {
			if part.from < last || part.to < part.from {
				t.Fatalf("lines %v after %d", part, last)
			}
			last = part.to
		}
		rustModulesIn(context.Background(), content)
	})
}
