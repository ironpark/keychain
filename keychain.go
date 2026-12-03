package keychain

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// DefaultTimeout bounds each call to the operating system's store, which
// may block on an interactive unlock or permission dialog that nobody
// answers.
const DefaultTimeout = 20 * time.Second

// MaxWindowsSecretBytes is the maximum credential blob length accepted by
// Windows Credential Manager (CRED_MAX_CREDENTIAL_BLOB_SIZE = 5 * 512).
// Portable callers should keep secrets within this size.
const MaxWindowsSecretBytes = 2560

// Store reads, writes, and deletes secrets keyed by (service, account).
type Store interface {
	// Name returns a human-readable name for the backing store, such as
	// "macOS Keychain", "Secret Service", "Windows Credential Manager",
	// or "memory".
	Name() string
	// Get reads the secret for service and account.
	// It returns ErrNotFound if no matching secret exists.
	Get(service, account string) (string, error)
	// Set writes value for service and account, creating or replacing
	// any existing entry.
	Set(service, account, value string) error
	// Delete removes the secret for service and account.
	// It returns ErrNotFound if no matching secret exists.
	Delete(service, account string) error
}

var (
	// ErrNotFound reports that no secret exists for the given service and account.
	ErrNotFound = errors.New("keychain: secret not found")

	// ErrTimeout reports that the system keychain did not answer within
	// the configured timeout (for example, while waiting for the user to
	// unlock it or approve access).
	ErrTimeout = errors.New("keychain: operation timed out")

	// ErrUnsupported reports that this operating system or build target
	// has no supported system keychain implementation.
	ErrUnsupported = fmt.Errorf("keychain: unsupported platform: %w", errors.ErrUnsupported)

	// ErrUnavailable reports that the operating system supports a keychain,
	// but none is reachable in the current environment (for example, a
	// headless Linux session with no Secret Service, or a test binary).
	ErrUnavailable = errors.New("keychain: system store unavailable")

	// ErrDenied reports that the user canceled or denied an unlock or
	// permission prompt.
	ErrDenied = errors.New("keychain: access denied by user")

	// ErrLocked reports that the keychain is locked and cannot be unlocked
	// interactively in the current session.
	ErrLocked = errors.New("keychain: store is locked")

	// ErrTooLarge reports that the secret value or metadata exceeds the
	// platform store's size limits.
	ErrTooLarge = errors.New("keychain: secret exceeds platform size limit")
)

type config struct {
	timeout      time.Duration
	allowInTests bool
}

// Option configures [System].
type Option func(*config)

// WithTimeout sets the per-operation timeout for [System] (including its
// initial availability probe) and all subsequent Store calls.
// A value <= 0 disables timeouts. Defaults to [DefaultTimeout].
func WithTimeout(d time.Duration) Option {
	return func(c *config) {
		if d < 0 {
			d = 0
		}
		c.timeout = d
	}
}

// WithAllowInTests permits [System] to reach the real operating system
// keychain even when running inside `go test` ([testing.Testing]).
// Intended only for explicit opt-in integration tests.
func WithAllowInTests() Option {
	return func(c *config) {
		c.allowInTests = true
	}
}

// System opens the operating system's credential store if one is available
// in the current session.
//
// In `go test` binaries, System returns an error wrapping [ErrUnavailable]
// unless [WithAllowInTests] is provided.
func System(opts ...Option) (Store, error) {
	cfg := config{
		timeout: DefaultTimeout,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if testing.Testing() && !cfg.allowInTests {
		return nil, fmt.Errorf("%w: tests do not access the user's keychain (use keychain.Memory or WithAllowInTests)", ErrUnavailable)
	}
	var (
		store Store
		err   error
	)
	if cfg.timeout > 0 {
		store, err = callWithin(cfg.timeout, func() (Store, error) {
			return openSystem(cfg)
		})
	} else {
		store, err = openSystem(cfg)
	}
	if err != nil {
		return nil, err
	}
	if cfg.timeout > 0 {
		return &timedStore{store: store, timeout: cfg.timeout}, nil
	}
	return store, nil
}

// validateKey ensures service and account are valid UTF-8 strings without
// NUL bytes, which D-Bus, Win32 UTF-16 APIs, and CFString reject or mangle.
func validateKey(service, account string) error {
	if !utf8.ValidString(service) || strings.IndexByte(service, 0) >= 0 {
		return errors.New("keychain: service must be valid UTF-8 without NUL bytes")
	}
	if !utf8.ValidString(account) || strings.IndexByte(account, 0) >= 0 {
		return errors.New("keychain: account must be valid UTF-8 without NUL bytes")
	}
	return nil
}

// timedStore bounds each call on an underlying Store. If a blocking OS call
// (such as a modal macOS Keychain prompt) does not return before timeout,
// the caller receives ErrTimeout while the blocked goroutine finishes on
// its own without racing on shared memory.
type timedStore struct {
	store   Store
	timeout time.Duration
}

func (t *timedStore) Name() string { return t.store.Name() }

func (t *timedStore) Get(service, account string) (string, error) {
	return callWithin(t.timeout, func() (string, error) {
		return t.store.Get(service, account)
	})
}

func (t *timedStore) Set(service, account, value string) error {
	_, err := callWithin(t.timeout, func() (struct{}, error) {
		return struct{}{}, t.store.Set(service, account, value)
	})
	return err
}

func (t *timedStore) Delete(service, account string) error {
	_, err := callWithin(t.timeout, func() (struct{}, error) {
		return struct{}{}, t.store.Delete(service, account)
	})
	return err
}

type callResult[T any] struct {
	val T
	err error
}

func callWithin[T any](timeout time.Duration, fn func() (T, error)) (T, error) {
	done := make(chan callResult[T], 1)
	go func() {
		v, err := fn()
		done <- callResult[T]{val: v, err: err}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case res := <-done:
		return res.val, res.err
	case <-timer.C:
		var zero T
		return zero, fmt.Errorf("%w after %v", ErrTimeout, timeout)
	}
}
