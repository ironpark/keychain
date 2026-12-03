package keychain_test

import (
	"context"
	"errors"
	"fmt"

	"github.com/ironpark/keychain"
)

func ExampleMemory() {
	ctx := context.Background()
	store := keychain.NewMemory()

	_ = store.Set(ctx, "com.example.app", "api-token", "sk-secret")
	val, err := store.Get(ctx, "com.example.app", "api-token")
	fmt.Println(val, err)

	_ = store.Delete(ctx, "com.example.app", "api-token")
	_, err = store.Get(ctx, "com.example.app", "api-token")
	fmt.Println(errors.Is(err, keychain.ErrNotFound))
	// Output:
	// sk-secret <nil>
	// true
}

func ExampleScope() {
	ctx := context.Background()
	store := keychain.NewMemory()
	app := keychain.Scope(store, "com.example.app")

	_ = app.Set(ctx, "refresh-token", "tok_123")
	val, _ := app.Get(ctx, "refresh-token")
	fmt.Println(app.Service(), val)
	// Output:
	// com.example.app tok_123
}
