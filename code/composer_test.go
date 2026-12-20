// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"testing"
)

func TestComposerManifest(t *testing.T) {
	items, overflow, gap := scanComposerContext(context.Background(), []byte(`{"name": "acme/shop", "require": {"php": ">=8.2", "ext-openssl": "*",
		"PHPSecLib/phpseclib": "^3.0", "firebase/php-jwt": "v6.10.0", "acme/firebase/php-jwt": "1.0.0", "paragonie/halite": {"x": 1}}, "require-dev": []}`), 10)
	if overflow || gap != "" {
		t.Fatal(gap)
	}
	assertManifestItems(t, items, "composer_manifest", "declared_production", []string{"ext-openssl *", "firebase/php-jwt 6.10.0", "paragonie/halite ", "phpseclib/phpseclib ^3.0"})
	items, _, gap = scanComposerContext(context.Background(), []byte(`{"require": [], "require-dev": {"lcobucci/jwt": "dev-main#secret"}}`), 10)
	if gap != "" {
		t.Fatal(gap)
	}
	assertManifestItems(t, items, "composer_manifest", "declared_development", []string{"lcobucci/jwt "})
	if _, _, gap = scanComposerContext(context.Background(), []byte(`{"require": `), 10); gap == "" {
		t.Error("a broken file has a gap")
	}
	if items, overflow, _ = scanComposerContext(context.Background(), []byte(`{"require": {"ext-openssl": "*", "ext-sodium": "*"}}`), 1); len(items) != 1 || !overflow {
		t.Errorf("%+v", items)
	}
}

func TestComposerLock(t *testing.T) {
	items, overflow, gap := scanComposerLockContext(context.Background(), []byte(`{"packages": [{"name": "phpseclib/phpseclib", "version": "3.0.42"},
		{"name": "monolog/monolog", "version": "3.0.0"}, {"name": "firebase/php-jwt", "version": "v6.10.0"}], "packages-dev": []}`), 10)
	if overflow || gap != "" {
		t.Fatal(gap)
	}
	assertManifestItems(t, items, "composer_lockfile", "lockfile_recorded", []string{"phpseclib/phpseclib 3.0.42", "firebase/php-jwt 6.10.0"})
	for _, broken := range []string{"", "[]", "{}", `{"packages": {"a": 1}}`} {
		if _, _, gap := scanComposerLockContext(context.Background(), []byte(broken), 10); gap == "" {
			t.Errorf("%q has no gap", broken)
		}
	}
}

// A library can also belong to a part that is chosen when building.
func TestVcpkgFeatures(t *testing.T) {
	items, _, gap := scanVcpkgContext(context.Background(), []byte(`{"dependencies": ["openssl"], "features": {"tls": {"dependencies": ["mbedtls", "openssl"]}, "a": {}}}`), 10)
	if gap != "" {
		t.Fatal(gap)
	}
	assertManifestItems(t, items, "vcpkg_manifest", "declared", []string{"openssl ", "mbedtls "})
}

func TestVcpkgManifest(t *testing.T) {
	items, overflow, gap := scanVcpkgContext(context.Background(), []byte(`{"name": "shop", "dependencies": ["openssl", "zlib", {"name": "mbedtls", "version>=": "3.6.2"}, 3, {"host": true}]}`), 10)
	if overflow || gap != "" {
		t.Fatal(gap)
	}
	assertManifestItems(t, items, "vcpkg_manifest", "declared", []string{"openssl ", "mbedtls 3.6.2"})
	if items, overflow, _ = scanVcpkgContext(context.Background(), []byte(`{"dependencies": ["openssl", "mbedtls", "openssl"]}`), 1); len(items) != 1 || !overflow {
		t.Errorf("%+v", items)
	}
}
