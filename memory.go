package keychain

import (
	"slices"
	"strings"
	"sync"
)

// Memory is an in-memory [Store] intended for tests and headless harnesses.
// Its zero value is empty and ready to use.
//
// All methods on Memory (Get, Set, Delete, Name, Entries, Reset, CallCount,
// SetFail, SetLabel) are safe for concurrent use. Direct reads or writes to
// the exported fields Label, Fail, and Calls are only safe when no other
// goroutine is concurrently calling methods on Memory.
type Memory struct {
	mu   sync.Mutex
	data map[[2]string]string

	// Label overrides Name() when non-empty. Defaults to "memory".
	// Use SetLabel when mutating concurrently with Store methods.
	Label string

	// Fail, when non-nil, is returned by every Get, Set, and Delete call
	// to simulate a locked, denied, or broken keychain.
	// Use SetFail when mutating concurrently with Store methods.
	Fail error

	// Calls counts the total number of Get, Set, and Delete calls made.
	// Use CallCount when reading concurrently with Store methods.
	Calls int
}

// NewMemory returns a ready-to-use in-memory [Store].
func NewMemory() *Memory {
	return &Memory{}
}

// Name implements [Store].
func (m *Memory) Name() string {
	m.mu.Lock()
	label := m.Label
	m.mu.Unlock()
	if label != "" {
		return label
	}
	return "memory"
}

// SetLabel sets the store name returned by Name safely under the lock.
func (m *Memory) SetLabel(label string) {
	m.mu.Lock()
	m.Label = label
	m.mu.Unlock()
}

// SetFail configures an injected error safely under the lock.
func (m *Memory) SetFail(err error) {
	m.mu.Lock()
	m.Fail = err
	m.mu.Unlock()
}

// CallCount returns the total number of Get, Set, and Delete calls safely
// under the lock.
func (m *Memory) CallCount() int {
	m.mu.Lock()
	n := m.Calls
	m.mu.Unlock()
	return n
}

// Get implements [Store].
func (m *Memory) Get(service, account string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Calls++
	if m.Fail != nil {
		return "", m.Fail
	}
	v, ok := m.data[[2]string{service, account}]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

// Set implements [Store].
func (m *Memory) Set(service, account, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Calls++
	if m.Fail != nil {
		return m.Fail
	}
	if m.data == nil {
		m.data = make(map[[2]string]string)
	}
	m.data[[2]string{service, account}] = value
	return nil
}

// Delete implements [Store].
func (m *Memory) Delete(service, account string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Calls++
	if m.Fail != nil {
		return m.Fail
	}
	k := [2]string{service, account}
	if _, ok := m.data[k]; !ok {
		return ErrNotFound
	}
	delete(m.data, k)
	return nil
}

// Entries returns every stored (service, account) pair in sorted order.
func (m *Memory) Entries() [][2]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([][2]string, 0, len(m.data))
	for k := range m.data {
		out = append(out, k)
	}
	slices.SortFunc(out, func(a, b [2]string) int {
		if c := strings.Compare(a[0], b[0]); c != 0 {
			return c
		}
		return strings.Compare(a[1], b[1])
	})
	return out
}

// Reset clears all stored secrets and resets the call counter.
// It preserves Label and Fail.
func (m *Memory) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.data)
	m.Calls = 0
}
