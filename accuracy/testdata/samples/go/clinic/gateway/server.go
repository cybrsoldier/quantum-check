package gateway

import (
	"crypto/tls"
	"net/http"
	"time"
)

type Options struct {
	Addr     string
	CertFile string
	KeyFile  string
}

func portalConfig(opts Options) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(opts.CertFile, opts.KeyFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.CurveP256,
		},
	}, nil
}

// Run starts the patient portal and blocks until the server stops.
func Run(opts Options, handler http.Handler) error {
	cfg, err := portalConfig(opts)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              opts.Addr,
		Handler:           handler,
		TLSConfig:         cfg,
		ReadHeaderTimeout: 5 * time.Second,
	}
	return srv.ListenAndServeTLS("", "")
}

// NewLabClient talks to the blood lab, which still runs its first appliance.
func NewLabClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{
		ServerName:   "results.lab.example.org",
		MinVersion:   tls.VersionTLS10,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA},
	}
	return &http.Client{Transport: transport, Timeout: 20 * time.Second}
}
