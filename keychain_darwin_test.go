//go:build darwin && !ios

package keychain

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/ebitengine/purego"
)

type fakeDarwinSecurity struct {
	s *security

	nextRef  uintptr
	liveRefs map[uintptr]bool

	deleteCalls int
	addCalls    int
	updateCalls int
	modifyCalls int
	lastModLen  uint32
	lastModPtr  *byte
	lastModRef  uintptr

	onCopy   func(query uintptr, result *uintptr) int32
	onAdd    func(attrs uintptr, result uintptr) int32
	onUpdate func(query, attrs uintptr) int32
	onModify func(itemRef uintptr, attrList uintptr, length uint32, data *byte) int32
}

func newFakeDarwinSecurity() *fakeDarwinSecurity {
	f := &fakeDarwinSecurity{
		nextRef:  100,
		liveRefs: make(map[uintptr]bool),
	}
	alloc := func() uintptr {
		f.nextRef++
		ref := f.nextRef
		f.liveRefs[ref] = true
		return ref
	}
	f.s = &security{
		cfStringCreate: func(uintptr, *byte, int, uint32, bool) uintptr { return alloc() },
		cfDataCreate:   func(uintptr, *byte, int) uintptr { return alloc() },
		cfDictionaryCreate: func(uintptr, *uintptr, *uintptr, int, uintptr, uintptr) uintptr {
			return alloc()
		},
		cfRelease: func(ref uintptr) {
			delete(f.liveRefs, ref)
		},
		errorMessage: func(int32, uintptr) uintptr { return 0 },
		itemCopy: func(query uintptr, result *uintptr) int32 {
			if f.onCopy != nil {
				return f.onCopy(query, result)
			}
			return errSecItemNotFound
		},
		itemAdd: func(attrs uintptr, result uintptr) int32 {
			f.addCalls++
			if f.onAdd != nil {
				return f.onAdd(attrs, result)
			}
			return errSecSuccess
		},
		itemUpdate: func(query, attrs uintptr) int32 {
			f.updateCalls++
			if f.onUpdate != nil {
				return f.onUpdate(query, attrs)
			}
			return errSecSuccess
		},
		itemDelete: func(uintptr) int32 {
			f.deleteCalls++
			return errSecSuccess
		},
		itemModifyData: func(itemRef uintptr, attrList uintptr, length uint32, data *byte) int32 {
			f.modifyCalls++
			f.lastModRef = itemRef
			f.lastModLen = length
			f.lastModPtr = data
			if f.onModify != nil {
				return f.onModify(itemRef, attrList, length, data)
			}
			return errSecSuccess
		},
		cfTrue:          1,
		class:           2,
		genericPassword: 3,
		service:         4,
		account:         5,
		label:           6,
		valueData:       7,
		returnData:      8,
		returnRef:       9,
		matchLimit:      10,
		limitOne:        11,
	}
	return f
}

func (f *fakeDarwinSecurity) allocItemRef() uintptr {
	f.nextRef++
	ref := f.nextRef
	f.liveRefs[ref] = true
	return ref
}

func TestDarwinSetEmptyInPlace(t *testing.T) {
	ctx := context.Background()

	t.Run("updates existing item in place without calling SecItemDelete", func(t *testing.T) {
		f := newFakeDarwinSecurity()
		var itemRef uintptr
		f.onCopy = func(_ uintptr, result *uintptr) int32 {
			itemRef = f.allocItemRef()
			*result = itemRef
			return errSecSuccess
		}
		k := macKeychain{s: f.s}
		if err := k.Set(ctx, "svc", "acct", ""); err != nil {
			t.Fatalf("Set empty: %v", err)
		}
		if f.deleteCalls != 0 {
			t.Fatalf("SecItemDelete called %d times, want 0", f.deleteCalls)
		}
		if f.addCalls != 0 {
			t.Fatalf("SecItemAdd called %d times, want 0", f.addCalls)
		}
		if f.modifyCalls != 1 {
			t.Fatalf("SecKeychainItemModifyAttributesAndData called %d times, want 1", f.modifyCalls)
		}
		if f.lastModRef != itemRef || f.lastModLen != 0 || f.lastModPtr == nil {
			t.Fatalf("modify args = (ref=%d want %d, len=%d want 0, ptr=%p want non-nil)", f.lastModRef, itemRef, f.lastModLen, f.lastModPtr)
		}
		if len(f.liveRefs) != 0 {
			t.Fatalf("leaked CF references: %v", f.liveRefs)
		}
	})

	t.Run("modify failure preserves existing item and never deletes", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			status  int32
			wantErr error
		}{
			{"locked", errSecInteractionNotAllowed, ErrLocked},
			{"denied", errSecUserCanceled, ErrDenied},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newFakeDarwinSecurity()
				f.onCopy = func(_ uintptr, result *uintptr) int32 {
					*result = f.allocItemRef()
					return errSecSuccess
				}
				f.onModify = func(uintptr, uintptr, uint32, *byte) int32 {
					return tc.status
				}
				k := macKeychain{s: f.s}
				err := k.Set(ctx, "svc", "acct", "")
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Set empty err = %v, want %v", err, tc.wantErr)
				}
				if f.deleteCalls != 0 || f.addCalls != 0 {
					t.Fatalf("deleteCalls=%d addCalls=%d, want 0", f.deleteCalls, f.addCalls)
				}
				if len(f.liveRefs) != 0 {
					t.Fatalf("leaked CF references: %v", f.liveRefs)
				}
			})
		}
	})

	t.Run("creates brand new empty item via SecItemAdd", func(t *testing.T) {
		f := newFakeDarwinSecurity()
		k := macKeychain{s: f.s}
		if err := k.Set(ctx, "svc", "acct", ""); err != nil {
			t.Fatalf("Set new empty: %v", err)
		}
		if f.deleteCalls != 0 || f.modifyCalls != 0 || f.addCalls != 1 {
			t.Fatalf("delete=%d modify=%d add=%d, want 0/0/1", f.deleteCalls, f.modifyCalls, f.addCalls)
		}
		if len(f.liveRefs) != 0 {
			t.Fatalf("leaked CF references: %v", f.liveRefs)
		}
	})

	t.Run("handles concurrent delete between CopyMatching and Modify", func(t *testing.T) {
		f := newFakeDarwinSecurity()
		f.onCopy = func(_ uintptr, result *uintptr) int32 {
			*result = f.allocItemRef()
			return errSecSuccess
		}
		f.onModify = func(uintptr, uintptr, uint32, *byte) int32 {
			return errSecItemNotFound
		}
		k := macKeychain{s: f.s}
		if err := k.Set(ctx, "svc", "acct", ""); err != nil {
			t.Fatalf("Set empty race: %v", err)
		}
		if f.modifyCalls != 1 || f.addCalls != 1 || f.deleteCalls != 0 {
			t.Fatalf("modify=%d add=%d delete=%d, want 1/1/0", f.modifyCalls, f.addCalls, f.deleteCalls)
		}
		if len(f.liveRefs) != 0 {
			t.Fatalf("leaked CF references: %v", f.liveRefs)
		}
	})

	t.Run("handles concurrent create between CopyMatching and Add", func(t *testing.T) {
		f := newFakeDarwinSecurity()
		copyCalls := 0
		f.onCopy = func(_ uintptr, result *uintptr) int32 {
			copyCalls++
			if copyCalls == 1 {
				return errSecItemNotFound
			}
			*result = f.allocItemRef()
			return errSecSuccess
		}
		f.onAdd = func(uintptr, uintptr) int32 {
			return errSecDuplicateItem
		}
		k := macKeychain{s: f.s}
		if err := k.Set(ctx, "svc", "acct", ""); err != nil {
			t.Fatalf("Set empty duplicate retry: %v", err)
		}
		if copyCalls != 2 || f.addCalls != 1 || f.modifyCalls != 1 || f.deleteCalls != 0 {
			t.Fatalf("copy=%d add=%d modify=%d delete=%d, want 2/1/1/0", copyCalls, f.addCalls, f.modifyCalls, f.deleteCalls)
		}
		if len(f.liveRefs) != 0 {
			t.Fatalf("leaked CF references: %v", f.liveRefs)
		}
	})

	t.Run("fails before delete when modify symbol is unavailable and item exists", func(t *testing.T) {
		f := newFakeDarwinSecurity()
		f.s.itemModifyData = nil
		f.onAdd = func(uintptr, uintptr) int32 {
			return errSecDuplicateItem
		}
		k := macKeychain{s: f.s}
		err := k.Set(ctx, "svc", "acct", "")
		if !errors.Is(err, ErrUnsupported) {
			t.Fatalf("Set empty without modify symbol = %v, want ErrUnsupported", err)
		}
		if f.deleteCalls != 0 {
			t.Fatalf("SecItemDelete called %d times, want 0", f.deleteCalls)
		}
		if len(f.liveRefs) != 0 {
			t.Fatalf("leaked CF references: %v", f.liveRefs)
		}
	})
}

// TestDarwinEmptyUpdatePreservesItemIntegration verifies against the real macOS
// Keychain (when KEYCHAIN_INTEGRATION=1) that updating an existing secret to ""
// preserves the underlying keychain item (kSecAttrCreationDate stays identical).
func TestDarwinEmptyUpdatePreservesItemIntegration(t *testing.T) {
	if os.Getenv("KEYCHAIN_INTEGRATION") != "1" {
		t.Skip("set KEYCHAIN_INTEGRATION=1 to run against the real macOS Keychain")
	}
	ctx := context.Background()
	store, err := System(ctx, WithAllowInTests())
	if err != nil {
		t.Fatalf("System(WithAllowInTests): %v", err)
	}
	s, err := loadSecurity()
	if err != nil {
		t.Fatalf("loadSecurity: %v", err)
	}

	sec, err := purego.Dlopen(frameworkSecurity, purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		t.Fatal(err)
	}
	cf, err := purego.Dlopen(frameworkCoreFoundation, purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		t.Fatal(err)
	}
	kReturnAttrs, err := loadGlobal(sec, "kSecReturnAttributes")
	if err != nil {
		t.Fatal(err)
	}
	kCreationDate, err := loadGlobal(sec, "kSecAttrCreationDate")
	if err != nil {
		t.Fatal(err)
	}
	var cfDictGetValue func(dict, key uintptr) uintptr
	var cfDateGetAbsTime func(date uintptr) float64
	if err := registerSym(&cfDictGetValue, cf, "CFDictionaryGetValue"); err != nil {
		t.Fatal(err)
	}
	if err := registerSym(&cfDateGetAbsTime, cf, "CFDateGetAbsoluteTime"); err != nil {
		t.Fatal(err)
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		t.Fatal(err)
	}
	service := "github.com/ironpark/keychain.inplace." + hex.EncodeToString(rnd[:])
	account := "acct"
	t.Cleanup(func() { _ = store.Delete(context.Background(), service, account) })

	if err := store.Set(ctx, service, account, "initial-secret"); err != nil {
		t.Fatalf("initial Set: %v", err)
	}
	k := macKeychain{s: s}
	creationDate := func() float64 {
		t.Helper()
		q, free, err := k.query(service, account, kReturnAttrs, s.cfTrue, s.matchLimit, s.limitOne)
		if err != nil {
			t.Fatal(err)
		}
		defer free()
		var out uintptr
		if st := s.itemCopy(q, &out); st != errSecSuccess {
			t.Fatalf("query attributes: OSStatus %d", st)
		}
		defer s.cfRelease(out)
		dt := cfDictGetValue(out, kCreationDate)
		if dt == 0 {
			t.Fatal("missing kSecAttrCreationDate")
		}
		return cfDateGetAbsTime(dt)
	}

	t0 := creationDate()
	// kSecAttrCreationDate has 1-second resolution; wait >1s so Delete+Add
	// would produce a strictly newer timestamp.
	time.Sleep(1100 * time.Millisecond)

	if err := store.Set(ctx, service, account, ""); err != nil {
		t.Fatalf("Set empty: %v", err)
	}
	got, err := store.Get(ctx, service, account)
	if err != nil || got != "" {
		t.Fatalf("Get after Set empty = (%q, %v), want (\"\", nil)", got, err)
	}
	t1 := creationDate()
	if t1 != t0 {
		t.Fatalf("kSecAttrCreationDate changed from %.0f to %.0f (item was recreated instead of updated in place)", t0, t1)
	}

	if err := store.Set(ctx, service, account, "restored-secret"); err != nil {
		t.Fatalf("Set after empty: %v", err)
	}
	got, err = store.Get(ctx, service, account)
	if err != nil || got != "restored-secret" {
		t.Fatalf("Get after restore = (%q, %v), want (restored-secret, nil)", got, err)
	}
}
