//go:build linux

package secretservice

import "github.com/cockroachdb/errors"

type GNOMEKeyringBackend struct{}

func (g GNOMEKeyringBackend) Scheme() string {
	return "gkeyring"
}

func (g GNOMEKeyringBackend) Name() string {
	return "GNOME Keyring"
}

func (g GNOMEKeyringBackend) Query(uri string) (string, error) {
	return "", errors.New("Not implemented")
}
