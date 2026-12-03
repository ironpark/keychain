package keychain_test

import (
	"errors"
	"fmt"

	"github.com/ironpark/keychain"
)

func ExampleMemory() {
	store := keychain.NewMemory()

	_ = store.Set("com.example.app", "api-token", "sk-secret")
	val, err := store.Get("com.example.app", "api-token")
	fmt.Println(val, err)

	_ = store.Delete("com.example.app", "api-token")
	_, err = store.Get("com.example.app", "api-token")
	fmt.Println(errors.Is(err, keychain.ErrNotFound))
	// Output:
	// sk-secret <nil>
	// true
}

func ExampleForService() {
	store := keychain.NewMemory()
	app := keychain.ForService(store, "com.example.app")

	_ = app.Set("refresh-token", "tok_123")
	val, _ := app.Get("refresh-token")
	fmt.Println(app.Service(), val)
	// Output:
	// com.example.app tok_123
}
