package dispatch

import (
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type Depot struct {
	Name       string
	Host       string
	User       string
	KeyFile    string
	KnownHosts string
}

var baseConfig = ssh.Config{
	KeyExchanges: []string{
		"mlkem768x25519-sha256",
		"ecdh-sha2-nistp384",
	},
	Ciphers: []string{"aes256-ctr"},
	MACs:    []string{"hmac-sha2-256-etm@openssh.com"},
}

// Connect opens the connection for the route files of one depot.
func Connect(d Depot) (*ssh.Client, error) {
	pemBytes, err := os.ReadFile(d.KeyFile)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("depot %s: %w", d.Name, err)
	}
	hostKeys, err := knownhosts.New(d.KnownHosts)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{
		Config:          baseConfig,
		User:            d.User,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hostKeys,
		HostKeyAlgorithms: []string{
			ssh.KeyAlgoED25519,
		},
		Timeout: 15 * time.Second,
	}
	return ssh.Dial("tcp", net.JoinHostPort(d.Host, "22"), cfg)
}
