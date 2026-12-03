package keychain

import (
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
	store, err := System()
	if store != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("System() = (%v, %v), want (nil, ErrUnavailable)", store, err)
	}
}

func TestValidateKey(t *testing.T) {
	if err := validateKey("com.example.app", "alice"); err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}
	if err := validateKey("svc\x00bad", "alice"); err == nil {
		t.Fatal("NUL in service should fail")
	}
	if err := validateKey("svc", "acct\x00bad"); err == nil {
		t.Fatal("NUL in account should fail")
	}
	if err := validateKey(string([]byte{0xff, 0xfe}), "alice"); err == nil {
		t.Fatal("invalid UTF-8 in service should fail")
	}
	if err := validateKey("svc", string([]byte{0xff, 0xfe})); err == nil {
		t.Fatal("invalid UTF-8 in account should fail")
	}
}

func TestMemoryCRUD(t *testing.T) {
	var m Memory
	if got := m.Name(); got != "memory" {
		t.Fatalf("Name() = %q, want %q", got, "memory")
	}
	m.SetLabel("custom test store")
	if got := m.Name(); got != "custom test store" {
		t.Fatalf("Name() = %q, want %q", got, "custom test store")
	}

	if _, err := m.Get("svc", "acct"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty Get err = %v, want ErrNotFound", err)
	}

	if err := m.Set("svc", "acct", "secret-1"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if v, err := m.Get("svc", "acct"); err != nil || v != "secret-1" {
		t.Fatalf("Get = (%q, %v), want (%q, nil)", v, err, "secret-1")
	}

	// Overwrite existing secret.
	if err := m.Set("svc", "acct", "secret-2"); err != nil {
		t.Fatalf("Set overwrite: %v", err)
	}
	if v, err := m.Get("svc", "acct"); err != nil || v != "secret-2" {
		t.Fatalf("Get after overwrite = (%q, %v), want (%q, nil)", v, err, "secret-2")
	}

	// Empty value is distinct from ErrNotFound.
	if err := m.Set("svc", "empty", ""); err != nil {
		t.Fatalf("Set empty: %v", err)
	}
	if v, err := m.Get("svc", "empty"); err != nil || v != "" {
		t.Fatalf("Get empty = (%q, %v), want (\"\", nil)", v, err)
	}

	// Different account is not found.
	if _, err := m.Get("svc", "other"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get other err = %v, want ErrNotFound", err)
	}

	// Entries sorted order.
	_ = m.Set("alpha", "z", "1")
	_ = m.Set("alpha", "a", "2")
	wantEntries := [][2]string{
		{"alpha", "a"},
		{"alpha", "z"},
		{"svc", "acct"},
		{"svc", "empty"},
	}
	if got := m.Entries(); !slices.Equal(got, wantEntries) {
		t.Fatalf("Entries() = %v, want %v", got, wantEntries)
	}

	// Delete then delete again.
	if err := m.Delete("svc", "acct"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := m.Delete("svc", "acct"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete err = %v, want ErrNotFound", err)
	}

	// Fail injection via thread-safe setter.
	m.SetFail(ErrLocked)
	if err := m.Set("svc", "acct", "x"); !errors.Is(err, ErrLocked) {
		t.Fatalf("Set with Fail = %v, want ErrLocked", err)
	}
	if _, err := m.Get("svc", "empty"); !errors.Is(err, ErrLocked) {
		t.Fatalf("Get with Fail = %v, want ErrLocked", err)
	}
	if err := m.Delete("svc", "empty"); !errors.Is(err, ErrLocked) {
		t.Fatalf("Delete with Fail = %v, want ErrLocked", err)
	}

	// Reset clears entries and call count, preserves Fail & Label.
	m.Reset()
	if m.CallCount() != 0 {
		t.Fatalf("CallCount after Reset = %d, want 0", m.CallCount())
	}
	if len(m.Entries()) != 0 {
		t.Fatalf("Entries after Reset = %v, want empty", m.Entries())
	}
	if m.Fail != ErrLocked || m.Label != "custom test store" {
		t.Fatalf("Reset modified Fail/Label: Fail=%v Label=%q", m.Fail, m.Label)
	}
}

func TestMemoryConcurrent(t *testing.T) {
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
				if err := m.Set(svc, acct, val); err != nil {
					t.Errorf("Set: %v", err)
					return
				}
				got, err := m.Get(svc, acct)
				if err != nil || got != val {
					t.Errorf("Get = (%q, %v), want (%q, nil)", got, err, val)
					return
				}
				_ = m.Entries()
				_ = m.CallCount()
				m.SetLabel("concurrent")
			}
			if err := m.Delete(svc, acct); err != nil {
				t.Errorf("Delete: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if len(m.Entries()) != 0 {
		t.Fatalf("remaining entries = %v, want empty", m.Entries())
	}
	if m.CallCount() == 0 {
		t.Fatal("CallCount = 0, want > 0")
	}
}

func TestForService(t *testing.T) {
	m := NewMemory()
	s := ForService(m, "com.example.app")
	if s.Name() != "memory" {
		t.Fatalf("Name() = %q", s.Name())
	}
	if s.Service() != "com.example.app" {
		t.Fatalf("Service() = %q", s.Service())
	}
	if s.Store() != m {
		t.Fatalf("Store() did not return underlying store")
	}
	if err := s.Set("token", "abc123"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, err := s.Get("token")
	if err != nil || got != "abc123" {
		t.Fatalf("Get = (%q, %v)", got, err)
	}
	if raw, err := m.Get("com.example.app", "token"); err != nil || raw != "abc123" {
		t.Fatalf("underlying Get = (%q, %v)", raw, err)
	}
	if err := s.Delete("token"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s.Get("token"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after Delete = %v, want ErrNotFound", err)
	}
}

func TestForServicePanicsOnNil(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("ForService(nil, ...) did not panic")
		}
	}()
	_ = ForService(nil, "svc")
}

type blockingStore struct {
	unblock chan struct{}
}

func (b *blockingStore) Name() string { return "blocking" }
func (b *blockingStore) Get(string, string) (string, error) {
	<-b.unblock
	return "late", nil
}
func (b *blockingStore) Set(string, string, string) error {
	<-b.unblock
	return nil
}
func (b *blockingStore) Delete(string, string) error {
	<-b.unblock
	return nil
}

func TestTimedStoreTimeout(t *testing.T) {
	b := &blockingStore{unblock: make(chan struct{})}
	defer close(b.unblock)

	ts := &timedStore{store: b, timeout: 25 * time.Millisecond}
	if ts.Name() != "blocking" {
		t.Fatalf("Name() = %q", ts.Name())
	}
	if _, err := ts.Get("s", "a"); !errors.Is(err, ErrTimeout) {
		t.Fatalf("Get err = %v, want ErrTimeout", err)
	}
	if err := ts.Set("s", "a", "v"); !errors.Is(err, ErrTimeout) {
		t.Fatalf("Set err = %v, want ErrTimeout", err)
	}
	if err := ts.Delete("s", "a"); !errors.Is(err, ErrTimeout) {
		t.Fatalf("Delete err = %v, want ErrTimeout", err)
	}
}

type racingStore struct {
	delay time.Duration
}

func (r *racingStore) Name() string { return "racing" }
func (r *racingStore) Get(string, string) (string, error) {
	time.Sleep(r.delay)
	return "completed-value", nil
}
func (r *racingStore) Set(string, string, string) error { return nil }
func (r *racingStore) Delete(string, string) error      { return nil }

// TestTimedStoreGetTimeoutRace deliberately races Get completion against
// the timer firing to catch any shared-variable data race under -race.
func TestTimedStoreGetTimeoutRace(t *testing.T) {
	for range 40 {
		ts := &timedStore{
			store:   &racingStore{delay: 500 * time.Microsecond},
			timeout: 500 * time.Microsecond,
		}
		v, err := ts.Get("s", "a")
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
	store, err := System(WithAllowInTests())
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
	t.Cleanup(func() { _ = store.Delete(service, account) })

	if _, err := store.Get(service, account); !errors.Is(err, ErrNotFound) {
		t.Fatalf("initial Get err = %v, want ErrNotFound", err)
	}
	for _, val := range []string{
		"hello-secret-1",
		"hello-secret-2-한국어",
		"",
		"binary-\x00-\xff-payload",
		strings.Repeat("x", MaxWindowsSecretBytes),
	} {
		if err := store.Set(service, account, val); err != nil {
			t.Fatalf("Set(%d bytes): %v", len(val), err)
		}
		got, err := store.Get(service, account)
		if err != nil || got != val {
			t.Fatalf("Get(%d bytes) = (%d bytes, %v), want exact match", len(val), len(got), err)
		}
	}
	if err := store.Delete(service, account); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Get(service, account); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after Delete err = %v, want ErrNotFound", err)
	}
	if err := store.Delete(service, account); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete err = %v, want ErrNotFound", err)
	}
}
