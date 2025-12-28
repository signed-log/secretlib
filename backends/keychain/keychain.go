//go:build darwin && !ios

package keychain

import (
	"net/url"
	"strings"

	"github.com/cockroachdb/errors"
	gokeychain "github.com/keybase/go-keychain"
	"github.com/signed-log/secretlib/utils"
)

// KeychainBackend sets the type required by the application
// If nil, it will be set to [keychain.SecClassGenericPassword].
type KeychainBackend struct {
	Type *gokeychain.SecClass
}

// queryItem is a variable to allow mocking in tests
var queryItem = gokeychain.QueryItem

// Scheme returns the URI scheme for the Provider.
func (k KeychainBackend) Scheme() string {
	return "keychain"
}

func (k KeychainBackend) Name() string {
	return "macOS Keychain"
}

func (k KeychainBackend) Query(uri string) (string, error) {
	url, err := url.Parse(uri)
	if err != nil {
		return "", errors.Wrapf(err, "Empty or Malformed URL: %s", uri)
	}
	if url == nil {
		return "", errors.Newf("Empty or Malformed URL: %s", uri)
	}
	if url.Scheme != k.Scheme() {
		return "", errors.Newf("Wrong prefix for provider keychain: %s", url.Scheme)
	}
	trimmedPath := strings.Split(strings.Trim(url.Path, "/"), "/")
	if len(trimmedPath) != 1 {
		return "", errors.Newf(
			"Path %s has too many arguments %d",
			strings.Trim(url.Path, "/"),
			len(strings.Split(strings.Trim(url.Path, "/"), "/")),
		)
	}

	service := url.Host
	account := trimmedPath[0]
	if account == "" {
		return "", errors.New("Account cannot be empty")
	}

	// Helper to execute a query for a specific class
	queryFn := func(class gokeychain.SecClass) (string, error) {
		q := gokeychain.NewItem()
		q.SetSecClass(class)
		if class == gokeychain.SecClassInternetPassword {
			q.SetServer(service)
		} else {
			q.SetService(service)
		}
		q.SetAccount(account)
		q.SetMatchLimit(gokeychain.MatchLimitOne)
		q.SetReturnData(true)

		results, err := queryItem(q)
		if err != nil {
			return "", err
		}
		if len(results) < 1 {
			return "", utils.ErrNotFound
		}
		return string(results[0].Data), nil
	}

	// 1. Strict Mode: If user predefined the Type, only query that.
	if k.Type != nil {
		res, err := queryFn(*k.Type)
		if err != nil {
			return "", errors.Wrap(err, "Error executing strict query")
		}
		return res, nil
	}

	// 2. Fallback Mode: Try Generic first.
	res, err := queryFn(gokeychain.SecClassGenericPassword)
	if err == nil {
		return res, nil
	}
	if !errors.Is(err, utils.ErrNotFound) {
		return "", errors.Wrap(err, "Error querying generic password")
	}

	// 3. Fallback Mode: Try Internet second.
	res, err = queryFn(gokeychain.SecClassInternetPassword)
	if err != nil {
		if errors.Is(err, utils.ErrNotFound) {
			return "", utils.ErrNotFound
		}
		return "", errors.Wrap(err, "Error querying internet password")
	}

	return res, nil
}