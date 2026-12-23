// Package vaultkeys gives every depot its keys in Azure Key Vault.
package vaultkeys

import (
	"context"
	"log/slog"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
)

type Config struct {
	VaultURL    string `yaml:"vault_url"`
	DefaultKind string `yaml:"default_kind"`
	KeyBits     int32  `yaml:"key_bits"`
}

// tableIndex describes an index of the depot table.
type tableIndex struct {
	Name    string
	KeySpec string
}

var depotIndex = tableIndex{Name: "depot_city", KeySpec: "country, city DESC"}

type Vault struct {
	cfg    Config
	client *azkeys.Client
}

func Open(cfg Config) (*Vault, error) {
	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, err
	}
	client, err := azkeys.NewClient(cfg.VaultURL, cred, nil)
	if err != nil {
		return nil, err
	}
	return &Vault{cfg: cfg, client: client}, nil
}

func (v *Vault) CreateDepotKey(ctx context.Context, depot string) error {
	params := azkeys.CreateKeyParameters{Kty: to.Ptr(azkeys.KeyType(v.cfg.DefaultKind))}
	if v.cfg.KeyBits > 0 {
		params.KeySize = to.Ptr(v.cfg.KeyBits)
	}
	_, err := v.client.CreateKey(ctx, "depot-"+depot, params, nil)
	return err
}

func (v *Vault) CreateSealKey(ctx context.Context) (string, error) {
	resp, err := v.client.CreateKey(ctx, "container-seals", azkeys.CreateKeyParameters{
		Kty:   to.Ptr(azkeys.KeyTypeEC),
		Curve: to.Ptr(azkeys.CurveNameP256K),
	}, nil)
	if err != nil {
		return "", err
	}
	return resp.Key.KID.Version(), nil
}

func (v *Vault) Seal(ctx context.Context, version string, digest []byte) ([]byte, error) {
	resp, err := v.client.Sign(ctx, "container-seals", version, azkeys.SignParameters{
		Algorithm: to.Ptr(azkeys.SignatureAlgorithmES256K),
		Value:     digest,
	}, nil)
	return resp.Result, err
}

func (v *Vault) WrapDepotSecret(ctx context.Context, depot string, secret []byte) ([]byte, error) {
	params := azkeys.KeyOperationParameters{Algorithm: to.Ptr(azkeys.EncryptionAlgorithmRSAOAEP256), Value: secret}
	resp, err := v.client.WrapKey(ctx, "depot-"+depot, "", params, nil)
	return resp.Result, err
}

func (v *Vault) LogKeys(ctx context.Context) error {
	pager := v.client.NewListKeyPropertiesPager(nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return err
		}
		for _, key := range page.Value {
			slog.Info("vault key", "id", key.KID.Name(), "index", depotIndex.Name)
		}
	}
	return nil
}
