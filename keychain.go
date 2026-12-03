package keychain

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// DefaultTimeout bounds each call to the operating system's store when the
// caller's context does not already carry an earlier deadline.
const DefaultTimeout = 20 * time.Second

// MaxPortableSecretBytes is the largest secret value guaranteed to be
// accepted across all supported operating systems (2560 bytes, matching
// Windows Credential Manager's CRED_MAX_CREDENTIAL_BLOB_SIZE).
const MaxPortableSecretBytes = 2560

// Store reads, writes, and deletes secrets keyed by (service, account).
type Store interface {
	// Name returns a human-readable name for the backing store, such as
	// "macOS Keychain", "Secret Service", "Windows Credential Manager",
	// or "memory".
	Name() string
	// Get reads the secret for service and account.
	// It returns ErrNotFound if no matching secret exists.
	Get(ctx context.Context, service, account string) (string, error)
	// Set writes value for service and account, creating or replacing
	// any existing entry.
	Set(ctx context.Context, service, account, value string) error
	// Delete removes the secret for service and account.
	// It returns ErrNotFound if no matching secret exists.
	Delete(ctx context.Context, service, account string) error
}

var (
	// ErrNotFound reports that no secret exists for the given service and account.
	ErrNotFound = errors.New("keychain: secret not found")

	// ErrInvalid reports that a service or account key is empty, contains
	// NUL bytes, or is not valid UTF-8.
	ErrInvalid = errors.New("keychain: invalid key")

	// ErrTimeout reports that a keychain operation exceeded its deadline
	// (for example, while waiting for the user to unlock the keychain or
	// approve access). Timeout errors also wrap context.DeadlineExceeded
	// when triggered by a context deadline.
	ErrTimeout = errors.New("keychain: operation timed out")

	// ErrUnsupported reports that this operating system or build target
	// has no supported system keychain implementation. System errors on
	// unsupported targets wrap both ErrUnavailable and ErrUnsupported.
	ErrUnsupported = fmt.Errorf("keychain: unsupported platform: %w", errors.ErrUnsupported)

	// ErrUnavailable reports that no system keychain is reachable in the
	// current environment (for example, an unsupported platform, a headless
	// Linux session with no Secret Service, or a test binary).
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

// WithTimeout sets the default per-operation timeout for [System] (including
// its initial availability probe) and all subsequent Store calls. If a
// caller's context already carries an earlier deadline, that deadline wins.
// A value <= 0 disables the default timeout so only the caller's context
// governs cancellation. Defaults to [DefaultTimeout].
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
func System(ctx context.Context, opts ...Option) (Store, error) {
	if ctx == nil {
		panic("keychain: System called with nil Context")
	}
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
	opCtx, cancel := withOpTimeout(ctx, cfg.timeout)
	defer cancel()

	store, err := callWithin(opCtx, func() (Store, error) {
		return openSystem(opCtx, cfg)
	})
	if err != nil {
		return nil, err
	}
	return &boundedStore{store: store, timeout: cfg.timeout}, nil
}

// validateKey ensures service and account are non-empty valid UTF-8 strings
// without NUL bytes, enforcing uniform rules across Memory and every OS store.
func validateKey(service, account string) error {
	if service == "" {
		return fmt.Errorf("%w: service must not be empty", ErrInvalid)
	}
	if !utf8.ValidString(service) || strings.IndexByte(service, 0) >= 0 {
		return fmt.Errorf("%w: service must be valid UTF-8 without NUL bytes", ErrInvalid)
	}
	if account == "" {
		return fmt.Errorf("%w: account must not be empty", ErrInvalid)
	}
	if !utf8.ValidString(account) || strings.IndexByte(account, 0) >= 0 {
		return fmt.Errorf("%w: account must be valid UTF-8 without NUL bytes", ErrInvalid)
	}
	return nil
}

func withOpTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout > 0 {
		return context.WithTimeout(ctx, timeout)
	}
	return ctx, func() {}
}

func mapContextErr(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", ErrTimeout, err)
	}
	return err
}

// boundedStore applies the configured default timeout and enforces context
// cancellation around an underlying Store. If a blocking OS call (such as a
// modal macOS Keychain prompt) does not return before ctx is done, the
// caller receives ErrTimeout or ctx.Err() without racing on shared memory.
type boundedStore struct {
	store   Store
	timeout time.Duration
}

func (b *boundedStore) Name() string { return b.store.Name() }

func (b *boundedStore) Get(ctx context.Context, service, account string) (string, error) {
	opCtx, cancel := withOpTimeout(ctx, b.timeout)
	defer cancel()
	return callWithin(opCtx, func() (string, error) {
		return b.store.Get(opCtx, service, account)
	})
}

func (b *boundedStore) Set(ctx context.Context, service, account, value string) error {
	opCtx, cancel := withOpTimeout(ctx, b.timeout)
	defer cancel()
	_, err := callWithin(opCtx, func() (struct{}, error) {
		return struct{}{}, b.store.Set(opCtx, service, account, value)
	})
	return err
}

func (b *boundedStore) Delete(ctx context.Context, service, account string) error {
	opCtx, cancel := withOpTimeout(ctx, b.timeout)
	defer cancel()
	_, err := callWithin(opCtx, func() (struct{}, error) {
		return struct{}{}, b.store.Delete(opCtx, service, account)
	})
	return err
}

type callResult[T any] struct {
	val T
	err error
}

func callWithin[T any](ctx context.Context, fn func() (T, error)) (T, error) {
	if err := ctx.Err(); err != nil {
		var zero T
		return zero, mapContextErr(err)
	}
	// Fast path when ctx cannot be canceled and has no deadline.
	if ctx.Done() == nil {
		return fn()
	}
	done := make(chan callResult[T], 1)
	go func() {
		v, err := fn()
		done <- callResult[T]{val: v, err: err}
	}()
	select {
	case res := <-done:
		return res.val, res.err
	case <-ctx.Done():
		var zero T
		return zero, mapContextErr(ctx.Err())
	}
}
