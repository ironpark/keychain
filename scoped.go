package keychain

import "context"

// Scoped binds a fixed service name to a [Store], for callers whose secrets
// all belong to one application or component (for example an app's
// reverse-DNS bundle identifier).
type Scoped struct {
	store   Store
	service string
}

// Scope returns a [Scoped] view over store bound to service.
// It panics if store is nil.
func Scope(store Store, service string) *Scoped {
	if store == nil {
		panic("keychain: Scope called with nil Store")
	}
	return &Scoped{store: store, service: service}
}

// Name returns the backing store's human-readable name.
func (s *Scoped) Name() string { return s.store.Name() }

// Service returns the bound service name.
func (s *Scoped) Service() string { return s.service }

// Store returns the underlying [Store].
func (s *Scoped) Store() Store { return s.store }

// Get reads the secret for account under the bound service.
func (s *Scoped) Get(ctx context.Context, account string) (string, error) {
	return s.store.Get(ctx, s.service, account)
}

// Set writes value for account under the bound service.
func (s *Scoped) Set(ctx context.Context, account, value string) error {
	return s.store.Set(ctx, s.service, account, value)
}

// Delete removes the secret for account under the bound service.
func (s *Scoped) Delete(ctx context.Context, account string) error {
	return s.store.Delete(ctx, s.service, account)
}
