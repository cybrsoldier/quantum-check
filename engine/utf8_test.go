// SPDX-License-Identifier: Apache-2.0

package engine

import "testing"

func TestUTF8(t *testing.T) {
	for _, data := range []string{"{é}", "\xef\xbb\xbf{é}", "\xff\xfe{\x00\xe9\x00}\x00", "\xfe\xff\x00{\x00\xe9\x00}"} {
		if got := string(UTF8([]byte(data))); got != "{é}" {
			t.Errorf("%q gives %q", data, got)
		}
	}
	if got := UTF8([]byte{0xff, 0xfe, 'a'}); len(got) != 0 {
		t.Errorf("half a character gives %q", got)
	}
}
