// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

// linesIn is what a scan of one file shows, with the line first.
func linesIn(t *testing.T, file, text string) []string {
	t.Helper()
	got := shownIn(t, map[string]string{file: text})
	for i, one := range got {
		got[i] = strings.TrimPrefix(one, file+":")
	}
	return got
}

// Calls of libraries that had no rule, each beside one that looks alike and
// shows nothing.
func TestMissingLibraries(t *testing.T) {
	for name, one := range map[string]struct {
		file, text string
		want       []string
	}{
		"mail in PHP": {"a.php", `<?php
use Symfony\Component\Mailer\Transport\Smtp\EsmtpTransport;
$a = new EsmtpTransport($host, 465, true);
$b = new SmtpTransport($host);
`, []string{"3 TLS key_establishment unknown"}},
		"a class of the project": {"a.php", "<?php\nnamespace App;\n$a = new EsmtpTransport($host);\n", nil},
		"signed addresses in PHP": {"a.php", `<?php
use Aws\S3\S3Client;
use Aws\Signature\SignatureV4;
$a = $this->client()->createPresignedRequest($command, '+5 minutes');
$b = new SignatureV4('s3', 'eu-west-1');
$c = createPresignedRequest($command);
`, []string{"4 HMAC-SHA-256 mac unknown", "5 HMAC-SHA-256 mac unknown"}},
		"signed addresses of another library": {"a.php", "<?php\nuse App\\Client;\n$a = $client->createPresignedRequest($command);\n", nil},
		"SSH in Java": {"A.java", `import com.jcraft.jsch.*;
class A {
  void a(JSch jsch) throws Exception {
    Session one = jsch.getSession(user, host, 22);
    HttpSession two = request.getSession(true); Object three = sessions.getSession(request, false);
  }
}
`, []string{"4 SSH key_establishment unknown"}},
		"a session of a page": {"A.java", "import jakarta.servlet.http.*;\nclass A { void a() { store.getSession(user, host, 22); } }\n", nil},
		"key stores and TLS in Java": {"A.java", `import java.security.*;
import javax.net.ssl.SSLContext;
class A {
  void a() throws Exception {
    KeyStore one = KeyStore.getInstance(KeyStore.getDefaultType());
    KeyStore two = KeyStore.getInstance("PKCS12");
    SSLContext three = SSLContext.getInstance(SSLSocketFactory.TLS);
    SSLContext four = SSLContext.getInstance("TLS");
    SSLContext five = SSLContext.getDefault();
  }
}
`, []string{"5 key_loading unknown", "6 key_loading unknown", "7 TLS key_establishment unknown", "8 TLS unknown unknown", "9 TLS key_establishment unknown"}},
		"another key store": {"A.java", "import com.example.*;\nclass A { Object a = KeyStore.getInstance(kind), b = SSLContext.getInstance(kind); }\n", nil},
		"a cipher in a variable in Rust": {"a.rs", `use openssl::symm::{encrypt, Cipher, Crypter, Mode};
fn a() {
    encrypt(self.cipher, key, None, &data);
    encrypt(Cipher::aes_128_cbc(), key, None, &data);
    Crypter::new(cipher, Mode::Encrypt, key, None);
    other::encrypt(cipher, key);
}
`, []string{"3 encryption unknown", "4 AES 128 encryption unknown", "5 encryption unknown"}},
		"a login in Python": {"a.py", "import httpx2\na = httpx2.DigestAuth(user, word)\nb = httpx2.BasicAuth(user, word)\n", []string{"2 hash unknown"}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := linesIn(t, one.file, one.text); !slices.Equal(got, one.want) {
				t.Errorf("%s\n got %q\nwant %q", one.text, got, one.want)
			}
		})
	}
}

// A connection that takes TLS later, or through an object, was not seen.
func TestConnectionsInGo(t *testing.T) {
	const text = `package a

import (
	"net/smtp"

	"github.com/go-ldap/ldap/v3"
	"github.com/quic-go/quic-go"
)

type box struct{ conn *smtp.Client }

func one(c *ldap.Conn, b *box) {
	c.StartTLS(conf)
	b.conn.StartTLS(conf)
	b.conn.Close()
	d, _ := ldap.DialURL("ldap://a")
	d.StartTLS(conf)
	d.Bind("a", "b")
	e, _ := smtp.Dial("a:25")
	e.StartTLS(conf)
	smtp.SendMail("a:25", nil, "a", nil, nil)
	f, _ := pool.Get("a").(*quic.Transport)
	if f == nil {
		f = &quic.Transport{Conn: conn}
	}
	f.Dial(ctx, address, conf, nil)
	other.StartTLS(conf)
	other.Dial(ctx, address, conf, nil)
}
`
	want := []string{}
	for i, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "StartTLS(") && !strings.Contains(line, "other") || strings.Contains(line, "SendMail(") || strings.Contains(line, "f.Dial(") {
			want = append(want, strconv.Itoa(i+1)+" TLS unknown unknown")
		}
	}
	if got := linesIn(t, "a.go", text); !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// The code in a text can hold another text with code in it.
func TestTextsInTexts(t *testing.T) {
	const start = "import { md5 } from 'js-md5';\n"
	for text, want := range map[string]int{
		"a = md5(`${md5(`${x}:1`)}:2`);":                            2,
		"a = md5(\n`${md5(`${x}:1`)}:2`);":                          2,
		"a = `${b ? `${md5(x)}` : ''}`; c = md5(y);":                2,
		"a = `${b ? '}`' : /[`}]/.test(b) /* } ` */}`; c = md5(y);": 1,
		"a = `${{ b: `}` }.b}`; c = `md5(x)`; d = md5(y);":          1,
		"a = `\\${md5(x)}`; c = md5(y);":                            1,
		"a = `${md5(x)`; c = md5(y);":                               1, // It has no end, so it is read as before.
		"a = `$`; b = `{`; c = md5(y);":                             1,
		"a = `${`${`${`${md5(x)}`}`}`}`;":                           1,
	} {
		for _, file := range []string{"a.ts", "a.js"} {
			if got := linesIn(t, file, start+text); len(got) != want {
				t.Errorf("%s: %s\n got %q, want %d", file, text, got, want)
			}
		}
	}
	deep := strings.Repeat("`${", 5000) + "md5(x)" + strings.Repeat("}`", 5000) + "\nmd5(y);"
	if got := linesIn(t, "a.ts", start+deep); len(got) == 0 {
		t.Error("nothing was found after a text with many others in it")
	}
}
