package keychain

import (
	"context"
	"slices"
	"strings"
	"sync"
)

// Entry identifies a secret stored in a [Memory] store.
type Entry struct {
	Service string
	Account string
}

// Memory is an in-memory [Store] safe for concurrent use, intended for
// tests and headless harnesses. Its zero value is empty and ready to use.
type Memory struct {
	mu    sync.Mutex
	data  map[Entry]string
	label string
	fail  error
	calls int
}

// NewMemory returns a ready-to-use in-memory [Store].
func NewMemory() *Memory {
	return &Memory{}
}

// Name implements [Store]. Defaults to "memory" unless overridden via [Memory.SetLabel].
func (m *Memory) Name() string {
	m.mu.Lock()
	label := m.label
	m.mu.Unlock()
	if label != "" {
		return label
	}
	return "memory"
}

// SetLabel overrides the human-readable store name returned by [Memory.Name].
func (m *Memory) SetLabel(label string) {
	m.mu.Lock()
	m.label = label
	m.mu.Unlock()
}

// SetFail configures an error returned by every subsequent Get, Set, and
// Delete call (simulating a locked, denied, or broken keychain). Pass nil
// to clear the injected error.
func (m *Memory) SetFail(err error) {
	m.mu.Lock()
	m.fail = err
	m.mu.Unlock()
}

// Calls returns the total number of Get, Set, and Delete calls made.
func (m *Memory) Calls() int {
	m.mu.Lock()
	n := m.calls
	m.mu.Unlock()
	return n
}

// Get implements [Store].
func (m *Memory) Get(ctx context.Context, service, account string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", mapContextErr(err)
	}
	if err := validateKey(service, account); err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if m.fail != nil {
		return "", m.fail
	}
	v, ok := m.data[Entry{Service: service, Account: account}]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

// Set implements [Store].
func (m *Memory) Set(ctx context.Context, service, account, value string) error {
	if err := ctx.Err(); err != nil {
		return mapContextErr(err)
	}
	if err := validateKey(service, account); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if m.fail != nil {
		return m.fail
	}
	if m.data == nil {
		m.data = make(map[Entry]string)
	}
	m.data[Entry{Service: service, Account: account}] = value
	return nil
}

// Delete implements [Store].
func (m *Memory) Delete(ctx context.Context, service, account string) error {
	if err := ctx.Err(); err != nil {
		return mapContextErr(err)
	}
	if err := validateKey(service, account); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if m.fail != nil {
		return m.fail
	}
	k := Entry{Service: service, Account: account}
	if _, ok := m.data[k]; !ok {
		return ErrNotFound
	}
	delete(m.data, k)
	return nil
}

// Entries returns every stored entry in sorted order.
func (m *Memory) Entries() []Entry {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Entry, 0, len(m.data))
	for k := range m.data {
		out = append(out, k)
	}
	slices.SortFunc(out, func(a, b Entry) int {
		if c := strings.Compare(a.Service, b.Service); c != 0 {
			return c
		}
		return strings.Compare(a.Account, b.Account)
	})
	return out
}

// Reset clears all stored secrets and resets the call counter.
// It preserves any configured label and fail error.
func (m *Memory) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.data)
	m.calls = 0
}
