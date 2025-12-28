//go:build windows

package wincred

import "github.com/cockroachdb/errors"

type WinCredBackend struct{}

func (w WinCredBackend) Scheme() string {
	return "wincred"
}

func (w WinCredBackend) Name() string {
	return "Windows Credentials"
}

func (w WinCredBackend) Query(uri string) (string, error) {
	return "", errors.New("Not implemented")
}
