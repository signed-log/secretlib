//go:build darwin && !ios

package keychain

import gokeychain "github.com/keybase/go-keychain"

// SetQueryItem is a test hook that allows external test packages (like keychain_test)
// to mock the underlying keychain access. It returns a function that restores
// the original value.
func SetQueryItem(fn func(gokeychain.Item) ([]gokeychain.QueryResult, error)) func() {
	old := queryItem
	queryItem = fn
	return func() {
		queryItem = old
	}
}
