//go:generate go run github.com/dmarkham/enumer -type=OnePasswordMethod
package onepassword

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/signed-log/secretlib/utils"
)

const opCli = "op"

type OnePasswordMethod int

const (
	CLI OnePasswordMethod = iota
	ServiceAccount
	Connect
)

type OnePasswordBackend struct {
	Method *OnePasswordMethod
}

func (o OnePasswordBackend) Scheme() string {
	return opCli
}

func (o OnePasswordBackend) Name() string {
	return "1Password"
}

func (o OnePasswordBackend) Query(uri string) (string, error) {
	if o.Method == nil {
		o.Method = utils.Ptr(CLI)
	}
	if !strings.HasPrefix(uri, "op://") {
		return "", errors.Newf("Unhandled URI scheme: %s", strings.Split(uri, "/")[0])
	}
	if *o.Method != CLI {
		return "", errors.Newf("Method not implemented yet")
	}
	output, err := o.QueryCLI(uri)
	return output, err
}

func (o OnePasswordBackend) QueryCLI(uri string) (string, error) {
	if !utils.CommandExists(opCli) {
		return "", errors.Newf("Command %s isn't in path %v", opCli, os.Getenv("PATH"))
	}
	// Timeout might be too small, since that may cause a auth prompt from 1P that won't be answed instandtly
	ctx, cancel := context.WithTimeout(
		context.Background(),
		time.Second*30, //nolint:mnd // Self-explainatory that it's a 30s for arbitrary
	)
	defer cancel()
	// TODO Do proper URL sanitizing to prevent shell exec
	cmd := exec.CommandContext(ctx, opCli, "read", "--", uri) //nolint:gosec
	output, err := cmd.Output()
	if err != nil {
		return "", errors.Wrapf(err, "Error calling op for URI %s", uri)
	}
	return string(output), nil
}