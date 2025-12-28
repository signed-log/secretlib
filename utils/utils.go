package utils

import (
	"os/exec"

	"github.com/cockroachdb/errors"
)

var ErrNotFound = errors.New("Secret not found")

func Ptr[E any](e E) *E {
	return &e
}

func CommandExists(cmd string) bool {
	_, err := exec.LookPath(cmd)
	return err == nil
}
