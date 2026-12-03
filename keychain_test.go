package keychain

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSystemRefusesTestsByDefault(t *testing.T) {
	store, err := System(context.Background())
	if store != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("System() = (%v, %v), want (nil, ErrUnavailable)", store, err)
	}
}

func TestSystemPanicsOnNilContext(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("System(nil) did not panic")
		}
	}()
	var nilCtx context.Context
	_, _ = System(nilCtx)
}

func TestValidateKey(t *testing.T) {
	if err := validateKey("com.example.app", "alice"); err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}
	cases := [][2]string{
		{"", "alice"},
		{"svc", ""},
		{"", ""},
		{"svc\x00bad", "alice"},
		{"svc", "acct\x00bad"},
		{string([]byte{0xff, 0xfe}), "alice"},
		{"svc", string([]byte{0xff, 0xfe})},
	}
	for _, tc := range cases {
		if err := validateKey(tc[0], tc[1]); !errors.Is(err, ErrInvalid) {
			t.Errorf("validateKey(%q, %q) = %v, want ErrInvalid", tc[0], tc[1], err)
		}
	}
}

func TestMemoryCRUDAndValidation(t *testing.T) {
	ctx := context.Background()
	var m Memory
	if got := m.Name(); got != "memory" {
		t.Fatalf("Name() = %q, want %q", got, "memory")
	}
	m.SetLabel("custom test store")
	if got := m.Name(); got != "custom test store" {
		t.Fatalf("Name() = %q, want %q", got, "custom test store")
	}

	// Memory enforces the same key validation as OS backends.
	if _, err := m.Get(ctx, "", "acct"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Get empty service = %v, want ErrInvalid", err)
	}
	if err := m.Set(ctx, "svc", "", "v"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Set empty account = %v, want ErrInvalid", err)
	}
	if err := m.Delete(ctx, "svc\x00x", "acct"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Delete NUL service = %v, want ErrInvalid", err)
	}

	// Canceled context is respected immediately.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := m.Get(canceled, "svc", "acct"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Get canceled = %v, want context.Canceled", err)
	}

	if _, err := m.Get(ctx, "svc", "acct"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty Get err = %v, want ErrNotFound", err)
	}

	if err := m.Set(ctx, "svc", "acct", "secret-1"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if v, err := m.Get(ctx, "svc", "acct"); err != nil || v != "secret-1" {
		t.Fatalf("Get = (%q, %v), want (%q, nil)", v, err, "secret-1")
	}

	// Overwrite existing secret.
	if err := m.Set(ctx, "svc", "acct", "secret-2"); err != nil {
		t.Fatalf("Set overwrite: %v", err)
	}
	if v, err := m.Get(ctx, "svc", "acct"); err != nil || v != "secret-2" {
		t.Fatalf("Get after overwrite = (%q, %v), want (%q, nil)", v, err, "secret-2")
	}

	// Empty value is distinct from ErrNotFound.
	if err := m.Set(ctx, "svc", "empty", ""); err != nil {
		t.Fatalf("Set empty: %v", err)
	}
	if v, err := m.Get(ctx, "svc", "empty"); err != nil || v != "" {
		t.Fatalf("Get empty = (%q, %v), want (\"\", nil)", v, err)
	}

	// Different account is not found.
	if _, err := m.Get(ctx, "svc", "other"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get other err = %v, want ErrNotFound", err)
	}

	// Entries sorted order.
	_ = m.Set(ctx, "alpha", "z", "1")
	_ = m.Set(ctx, "alpha", "a", "2")
	wantEntries := []Entry{
		{Service: "alpha", Account: "a"},
		{Service: "alpha", Account: "z"},
		{Service: "svc", Account: "acct"},
		{Service: "svc", Account: "empty"},
	}
	if got := m.Entries(); !slices.Equal(got, wantEntries) {
		t.Fatalf("Entries() = %v, want %v", got, wantEntries)
	}

	// Delete then delete again.
	if err := m.Delete(ctx, "svc", "acct"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := m.Delete(ctx, "svc", "acct"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete err = %v, want ErrNotFound", err)
	}

	// Fail injection.
	m.SetFail(ErrLocked)
	if err := m.Set(ctx, "svc", "acct", "x"); !errors.Is(err, ErrLocked) {
		t.Fatalf("Set with Fail = %v, want ErrLocked", err)
	}
	if _, err := m.Get(ctx, "svc", "empty"); !errors.Is(err, ErrLocked) {
		t.Fatalf("Get with Fail = %v, want ErrLocked", err)
	}
	if err := m.Delete(ctx, "svc", "empty"); !errors.Is(err, ErrLocked) {
		t.Fatalf("Delete with Fail = %v, want ErrLocked", err)
	}

	// Reset clears entries and call count, preserves fail & label.
	m.Reset()
	if m.Calls() != 0 {
		t.Fatalf("Calls after Reset = %d, want 0", m.Calls())
	}
	if len(m.Entries()) != 0 {
		t.Fatalf("Entries after Reset = %v, want empty", m.Entries())
	}
	if m.Name() != "custom test store" {
		t.Fatalf("Name after Reset = %q", m.Name())
	}
	if _, err := m.Get(ctx, "svc", "empty"); !errors.Is(err, ErrLocked) {
		t.Fatalf("Reset cleared Fail: got %v, want ErrLocked", err)
	}
	m.SetFail(nil)
	if _, err := m.Get(ctx, "svc", "empty"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after clearing Fail: got %v, want ErrNotFound", err)
	}
}

func TestMemoryConcurrent(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			svc := fmt.Sprintf("svc-%d", id%4)
			acct := fmt.Sprintf("acct-%d", id)
			for j := range 50 {
				val := fmt.Sprintf("val-%d-%d", id, j)
				if err := m.Set(ctx, svc, acct, val); err != nil {
					t.Errorf("Set: %v", err)
					return
				}
				got, err := m.Get(ctx, svc, acct)
				if err != nil || got != val {
					t.Errorf("Get = (%q, %v), want (%q, nil)", got, err, val)
					return
				}
				_ = m.Entries()
				_ = m.Calls()
				m.SetLabel("concurrent")
			}
			if err := m.Delete(ctx, svc, acct); err != nil {
				t.Errorf("Delete: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if len(m.Entries()) != 0 {
		t.Fatalf("remaining entries = %v, want empty", m.Entries())
	}
	if m.Calls() == 0 {
		t.Fatal("Calls = 0, want > 0")
	}
}

func TestScope(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	s := Scope(m, "com.example.app")
	if s.Name() != "memory" {
		t.Fatalf("Name() = %q", s.Name())
	}
	if s.Service() != "com.example.app" {
		t.Fatalf("Service() = %q", s.Service())
	}
	if s.Store() != m {
		t.Fatalf("Store() did not return underlying store")
	}
	if err := s.Set(ctx, "token", "abc123"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, err := s.Get(ctx, "token")
	if err != nil || got != "abc123" {
		t.Fatalf("Get = (%q, %v)", got, err)
	}
	if raw, err := m.Get(ctx, "com.example.app", "token"); err != nil || raw != "abc123" {
		t.Fatalf("underlying Get = (%q, %v)", raw, err)
	}
	if err := s.Delete(ctx, "token"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s.Get(ctx, "token"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after Delete = %v, want ErrNotFound", err)
	}
}

func TestScopePanicsOnNil(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("Scope(nil, ...) did not panic")
		}
	}()
	_ = Scope(nil, "svc")
}

type blockingStore struct {
	unblock chan struct{}
}

func (b *blockingStore) Name() string { return "blocking" }
func (b *blockingStore) Get(context.Context, string, string) (string, error) {
	<-b.unblock
	return "late", nil
}
func (b *blockingStore) Set(context.Context, string, string, string) error {
	<-b.unblock
	return nil
}
func (b *blockingStore) Delete(context.Context, string, string) error {
	<-b.unblock
	return nil
}

func TestBoundedStoreTimeoutAndCancel(t *testing.T) {
	b := &blockingStore{unblock: make(chan struct{})}
	defer close(b.unblock)

	bs := &boundedStore{store: b, timeout: 25 * time.Millisecond}
	if bs.Name() != "blocking" {
		t.Fatalf("Name() = %q", bs.Name())
	}
	ctx := context.Background()
	if _, err := bs.Get(ctx, "s", "a"); !errors.Is(err, ErrTimeout) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Get err = %v, want ErrTimeout+DeadlineExceeded", err)
	}
	if err := bs.Set(ctx, "s", "a", "v"); !errors.Is(err, ErrTimeout) {
		t.Fatalf("Set err = %v, want ErrTimeout", err)
	}
	if err := bs.Delete(ctx, "s", "a"); !errors.Is(err, ErrTimeout) {
		t.Fatalf("Delete err = %v, want ErrTimeout", err)
	}

	// Explicit caller cancel beats default timeout.
	bsLong := &boundedStore{store: b, timeout: 10 * time.Second}
	cctx, cancel := context.WithCancel(ctx)
	time.AfterFunc(15*time.Millisecond, cancel)
	if _, err := bsLong.Get(cctx, "s", "a"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Get canceled err = %v, want context.Canceled", err)
	}
}

type racingStore struct {
	delay time.Duration
}

func (r *racingStore) Name() string { return "racing" }
func (r *racingStore) Get(context.Context, string, string) (string, error) {
	time.Sleep(r.delay)
	return "completed-value", nil
}
func (r *racingStore) Set(context.Context, string, string, string) error { return nil }
func (r *racingStore) Delete(context.Context, string, string) error      { return nil }

// TestBoundedStoreGetTimeoutRace deliberately races Get completion against
// the deadline firing to catch any shared-variable data race under -race.
func TestBoundedStoreGetTimeoutRace(t *testing.T) {
	ctx := context.Background()
	for range 40 {
		bs := &boundedStore{
			store:   &racingStore{delay: 500 * time.Microsecond},
			timeout: 500 * time.Microsecond,
		}
		v, err := bs.Get(ctx, "s", "a")
		if err == nil && v != "completed-value" {
			t.Fatalf("unexpected value %q", v)
		}
		if err != nil && !errors.Is(err, ErrTimeout) {
			t.Fatalf("unexpected error %v", err)
		}
	}
}

// TestSystemIntegration exercises the real OS keychain when opted into via
// KEYCHAIN_INTEGRATION=1. It cleans up its randomly named test item.
func TestSystemIntegration(t *testing.T) {
	if os.Getenv("KEYCHAIN_INTEGRATION") != "1" {
		t.Skip("set KEYCHAIN_INTEGRATION=1 to run against the real OS keychain")
	}
	ctx := context.Background()
	store, err := System(ctx, WithAllowInTests())
	if err != nil {
		t.Fatalf("System(WithAllowInTests): %v", err)
	}
	t.Logf("using system store: %s", store.Name())

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		t.Fatal(err)
	}
	service := "github.com/ironpark/keychain.test." + hex.EncodeToString(rnd[:])
	account := "integration-account"
	t.Cleanup(func() { _ = store.Delete(context.Background(), service, account) })

	if _, err := store.Get(ctx, service, account); !errors.Is(err, ErrNotFound) {
		t.Fatalf("initial Get err = %v, want ErrNotFound", err)
	}
	for _, val := range []string{
		"hello-secret-1",
		"hello-secret-2-한국어",
		"",
		"binary-\x00-\xff-payload",
		strings.Repeat("x", MaxPortableSecretBytes),
	} {
		if err := store.Set(ctx, service, account, val); err != nil {
			t.Fatalf("Set(%d bytes): %v", len(val), err)
		}
		got, err := store.Get(ctx, service, account)
		if err != nil || got != val {
			t.Fatalf("Get(%d bytes) = (%d bytes, %v), want exact match", len(val), len(got), err)
		}
	}
	if err := store.Delete(ctx, service, account); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Get(ctx, service, account); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after Delete err = %v, want ErrNotFound", err)
	}
	if err := store.Delete(ctx, service, account); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete err = %v, want ErrNotFound", err)
	}
}
