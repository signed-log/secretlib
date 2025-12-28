//go:build darwin && !ios

package keychain_test

import (
	"testing"

	gokeychain "github.com/keybase/go-keychain"
	"github.com/signed-log/secretlib/backends/keychain"
	"github.com/signed-log/secretlib/utils"
)

// TestKeychainBackend_Basics verifies that the backend returns the expected
// scheme and human-readable name for identifying the provider.
func TestKeychainBackend_Basics(t *testing.T) {
	k := keychain.KeychainBackend{}
	if k.Scheme() != "keychain" {
		t.Errorf("expected scheme keychain, got %s", k.Scheme())
	}
	if k.Name() != "macOS Keychain" {
		t.Errorf("expected name macOS Keychain, got %s", k.Name())
	}
}

// TestKeychainBackend_Query_Validation ensures the Query method correctly
// validates URI formats before attempting keychain access to prevent malformed
// queries or potential security issues.
func TestKeychainBackend_Query_Validation(t *testing.T) {
	// Mock to prevent accidental real keychain access during validation tests
	restore := keychain.SetQueryItem(func(query gokeychain.Item) ([]gokeychain.QueryResult, error) {
		return []gokeychain.QueryResult{}, nil
	})
	defer restore()

	k := keychain.KeychainBackend{}

	tests := []struct {
		name    string
		uri     string
		wantErr bool
	}{
		{"Empty URI", "", true},
		{"Invalid URL", ":::", true},
		{"Wrong Scheme", "http://google.com", true},
		{"Too Many Args", "keychain://service/account/extra", true},
		{"Too Few Args (Root)", "keychain://service/", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := k.Query(tt.uri)
			if (err != nil) != tt.wantErr {
				t.Errorf("Query() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// TestKeychainBackend_Query_Success verifies that a successful lookup in the
// keychain returns the correct secret value by mocking the underlying library call.
func TestKeychainBackend_Query_Success(t *testing.T) {
	// Mock to simulate a successful result from the keychain
	expectedSecret := "my-secret-password"
	restore := keychain.SetQueryItem(func(query gokeychain.Item) ([]gokeychain.QueryResult, error) {
		return []gokeychain.QueryResult{
			{Data: []byte(expectedSecret)},
		}, nil
	})
	defer restore()

	k := keychain.KeychainBackend{}
	got, err := k.Query("keychain://myservice/myaccount")
	if err != nil {
		t.Fatalf("Query() unexpected error: %v", err)
	}
	if got != expectedSecret {
		t.Errorf("Query() = %s, want %s", got, expectedSecret)
	}
}

// TestKeychainBackend_Query_NotFound ensures that when the keychain returns no
// results, the backend correctly translates this into a standard ErrNotFound.
func TestKeychainBackend_Query_NotFound(t *testing.T) {
	// Mock to simulate a missing item in the keychain
	restore := keychain.SetQueryItem(func(query gokeychain.Item) ([]gokeychain.QueryResult, error) {
		return []gokeychain.QueryResult{}, nil
	})
	defer restore()

	k := keychain.KeychainBackend{}
	_, err := k.Query("keychain://myservice/missing")
	if err != utils.ErrNotFound {
		t.Errorf("Query() error = %v, want %v", err, utils.ErrNotFound)
	}
}

// TestKeychainBackend_Query_Fallback verifies the logic that tries multiple
// keychain classes (Generic then Internet) when a specific class isn't found.
func TestKeychainBackend_Query_Fallback(t *testing.T) {
	// Mock to simulate failing the first lookup (Generic) and succeeding on the second (Internet)
	expectedSecret := "internet-secret"
	callCount := 0
	restore := keychain.SetQueryItem(func(query gokeychain.Item) ([]gokeychain.QueryResult, error) {
		callCount++
		// First call: Generic Password -> Simulate Not Found to trigger fallback
		if callCount == 1 {
			return []gokeychain.QueryResult{}, nil
		}
		// Second call: Internet Password -> Simulate Success
		if callCount == 2 {
			return []gokeychain.QueryResult{
				{Data: []byte(expectedSecret)},
			}, nil
		}
		return []gokeychain.QueryResult{}, nil
	})
	defer restore()

	k := keychain.KeychainBackend{Type: nil} // Ensure nil to trigger fallback logic
	got, err := k.Query("keychain://myservice/myaccount")
	if err != nil {
		t.Fatalf("Query() unexpected error: %v", err)
	}
	if got != expectedSecret {
		t.Errorf("Query() = %s, want %s", got, expectedSecret)
	}
}

// helperSetupItem handles the boilerplate of adding an item to the real keychain
// and provides a cleanup function to ensure state is restored after the test.
func helperSetupItem(t *testing.T, item gokeychain.Item) func() {
	t.Helper()
	// Cleanup beforehand just in case a previous run failed and left garbage
	gokeychain.DeleteItem(item)

	// Add item to the real system keychain
	if err := gokeychain.AddItem(item); err != nil {
		t.Fatalf("Failed to add item to keychain: %v", err)
	}

	return func() {
		gokeychain.DeleteItem(item)
	}
}

// TestKeychainBackend_Integration_RealKeychain runs tests against the actual
// macOS system keychain to ensure real-world compatibility and verify that
// the fallback logic works with actual OS responses.
func TestKeychainBackend_Integration_RealKeychain(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	t.Run("GenericPassword", func(t *testing.T) {
		service := "integration-test-service"
		account := "integration-test-account"
		secret := "integration-test-secret-value"

		// Construct the item
		item := gokeychain.NewItem()
		item.SetSecClass(gokeychain.SecClassGenericPassword)
		item.SetService(service)
		item.SetAccount(account)
		item.SetData([]byte(secret))

		cleanup := helperSetupItem(t, item)
		defer cleanup()

		// Query using our backend
		k := keychain.KeychainBackend{}
		got, err := k.Query("keychain://" + service + "/" + account)
		if err != nil {
			t.Fatalf("Query failed: %v", err)
		}

		if got != secret {
			t.Errorf("expected %s, got %s", secret, got)
		}
	})

	t.Run("InternetPassword", func(t *testing.T) {
		internetServer := "integration-test-server.com"
		internetAccount := "integration-test-account-internet"
		internetSecret := "integration-test-secret-internet"

		// Construct the item
		itemInternet := gokeychain.NewItem()
		itemInternet.SetSecClass(gokeychain.SecClassInternetPassword)
		itemInternet.SetServer(internetServer)
		itemInternet.SetAccount(internetAccount)
		itemInternet.SetData([]byte(internetSecret))

		cleanup := helperSetupItem(t, itemInternet)
		defer cleanup()

		// Query using our backend (should fallback to Internet)
		// URI: keychain://server/account
		kInternet := keychain.KeychainBackend{}
		gotInternet, err := kInternet.Query("keychain://" + internetServer + "/" + internetAccount)
		if err != nil {
			t.Fatalf("Fallback Query failed: %v", err)
		}

		if gotInternet != internetSecret {
			t.Errorf("expected %s, got %s", internetSecret, gotInternet)
		}
	})

	t.Run("FallbackPriority", func(t *testing.T) {
		// Create both Generic and Internet passwords for the same "host" (Service/Server) and Account.
		// Verify Generic is preferred. Then delete Generic and verify Internet is returned.
		mixedService := "integration-mixed-service"
		mixedAccount := "integration-mixed-account"
		mixedGenericSecret := "mixed-secret-generic"
		mixedInternetSecret := "mixed-secret-internet"

		// 1. Add Generic
		itemMixedGeneric := gokeychain.NewItem()
		itemMixedGeneric.SetSecClass(gokeychain.SecClassGenericPassword)
		itemMixedGeneric.SetService(mixedService)
		itemMixedGeneric.SetAccount(mixedAccount)
		itemMixedGeneric.SetData([]byte(mixedGenericSecret))

		cleanupGeneric := helperSetupItem(t, itemMixedGeneric)
		
		genericExists := true
		defer func() {
			if genericExists {
				cleanupGeneric()
			}
		}()

		// 2. Add Internet
		itemMixedInternet := gokeychain.NewItem()
		itemMixedInternet.SetSecClass(gokeychain.SecClassInternetPassword)
		itemMixedInternet.SetServer(mixedService)
		itemMixedInternet.SetAccount(mixedAccount)
		itemMixedInternet.SetData([]byte(mixedInternetSecret))

		cleanupInternet := helperSetupItem(t, itemMixedInternet)
		defer cleanupInternet()

		// 3. Query - Should match Generic first
		kMixed := keychain.KeychainBackend{}
		gotMixed, err := kMixed.Query("keychain://" + mixedService + "/" + mixedAccount)
		if err != nil {
			t.Fatalf("Mixed Query failed: %v", err)
		}
		if gotMixed != mixedGenericSecret {
			t.Errorf("Priority check failed. Expected Generic secret '%s', got '%s'", mixedGenericSecret, gotMixed)
		}

		// 4. Delete Generic and Query again - Should Fallback to Internet
		cleanupGeneric()
		genericExists = false

		gotFallback, err := kMixed.Query("keychain://" + mixedService + "/" + mixedAccount)
		if err != nil {
			t.Fatalf("Mixed Fallback Query failed: %v", err)
		}
		if gotFallback != mixedInternetSecret {
			t.Errorf("Fallback check failed. Expected Internet secret '%s', got '%s'", mixedInternetSecret, gotFallback)
		}
	})
}