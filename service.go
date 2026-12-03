package keychain

// Service binds a fixed service name to a [Store], for callers whose
// secrets all belong to one application or component (for example an app's
// reverse-DNS bundle identifier).
type Service struct {
	store   Store
	service string
}

// ForService returns a [Service] view over store bound to service.
// It panics if store is nil.
func ForService(store Store, service string) *Service {
	if store == nil {
		panic("keychain: ForService called with nil Store")
	}
	return &Service{store: store, service: service}
}

// Name returns the backing store's human-readable name.
func (s *Service) Name() string { return s.store.Name() }

// Service returns the bound service name.
func (s *Service) Service() string { return s.service }

// Store returns the underlying [Store].
func (s *Service) Store() Store { return s.store }

// Get reads the secret for account under the bound service.
func (s *Service) Get(account string) (string, error) {
	return s.store.Get(s.service, account)
}

// Set writes value for account under the bound service.
func (s *Service) Set(account, value string) error {
	return s.store.Set(s.service, account, value)
}

// Delete removes the secret for account under the bound service.
func (s *Service) Delete(account string) error {
	return s.store.Delete(s.service, account)
}
