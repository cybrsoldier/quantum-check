# Go: post quantum key exchange in TLS, and ML-KEM for your own data

**Needs:** Go 1.24 or newer, with the newest update of your version, and `go 1.24` or higher in `go.mod`. ML-DSA signatures need Go 1.27.

## Change

**TLS.** Go 1.24 and newer offer `X25519MLKEM768` by themselves, for servers and clients. Three things can turn it off, so look for them:

1. The `go` line in `go.mod` is below 1.24. Then a new Go keeps the old behavior. Raise it: `go mod edit -go=1.24`.
2. `CurvePreferences` is set in a `tls.Config`. Remove it, or add the new method. The order does not matter:

   ```go
   CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP384, tls.CurveP256},
   ```

3. `GODEBUG` has `tlsmlkem=0`, in the environment, in `go.mod` or in a `//go:debug` line. Remove it.

Also remove a `MinVersion` of `tls.VersionTLS10` or `tls.VersionTLS11`, and a `MaxVersion` of `tls.VersionTLS12`. TLS 1.2 is the lowest version without any setting, and the new key exchange needs TLS 1.3.

**Your own data.** To agree on a key for data that you store or send yourself, [`crypto/mlkem`](https://pkg.go.dev/crypto/mlkem) has ML-KEM. Use it together with X25519, as TLS does, and do not invent the way to join them. Ask someone who knows cryptography to look at it.

## Test

```go
func TestKeyExchange(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	answer, err := server.Client().Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close()
	if got := answer.TLS.CurveID; got != tls.X25519MLKEM768 {
		t.Fatalf("key exchange %v", got)
	}
}
```

Use your own `tls.Config` in the test where you have one. `ConnectionState.CurveID` needs Go 1.25.

## Undo

Put the old lines back. For a quick test without a new build, `GODEBUG=tlsmlkem=0` turns the new key exchange off.

## Sources

Read on 20 December 2026.

- [Go 1.24: crypto/tls](https://go.dev/doc/go1.24)
- [Go: crypto/tls, Config](https://pkg.go.dev/crypto/tls#Config)
- [Go: moving from 256 bit curves to post quantum](https://go.dev/blog/go-256ecc-pqc)
- [Go 1.27: crypto/mldsa](https://go.dev/doc/go1.27)
