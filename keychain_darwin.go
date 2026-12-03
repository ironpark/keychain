//go:build darwin && !ios

package keychain

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

// The macOS Keychain is reached through Security.framework's generic
// password items (SecItem*) and CoreFoundation types, called via purego so
// the package builds with CGO_ENABLED=0.
//
// Items belong to the user's login keychain. macOS ties each item's access
// control list to the code signature of the binary that created it: a newly
// built or re-signed binary may prompt the user once to grant access.

const (
	errSecSuccess               = 0
	errSecUserCanceled          = -128
	errSecNotAvailable          = -25291
	errSecAuthFailed            = -25293
	errSecNoSuchKeychain        = -25294
	errSecDuplicateItem         = -25299
	errSecItemNotFound          = -25300
	errSecDataTooLarge          = -25302
	errSecNoDefaultKeychain     = -25307
	errSecInteractionNotAllowed = -25308
	errSecInteractionRequired   = -25315
	errSecInDarkWake            = -25320

	kCFStringEncodingUTF8   = 0x08000100
	frameworkSecurity       = "/System/Library/Frameworks/Security.framework/Security"
	frameworkCoreFoundation = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"

	darwinProbeService = "github.com/ironpark/keychain.probe"
	darwinProbeAccount = "probe"
)

type security struct {
	cfStringCreate     func(alloc uintptr, bytes *byte, n int, enc uint32, external bool) uintptr
	cfDataCreate       func(alloc uintptr, bytes *byte, n int) uintptr
	cfDataLength       func(data uintptr) int
	cfDataBytes        func(data uintptr) *byte
	cfDictionaryCreate func(alloc uintptr, keys, values *uintptr, n int, keyCB, valueCB uintptr) uintptr
	cfRelease          func(ref uintptr)
	cfStringUTF8       func(str uintptr, buf *byte, n int, enc uint32) bool

	itemAdd        func(attrs uintptr, result uintptr) int32
	itemCopy       func(query uintptr, result *uintptr) int32
	itemUpdate     func(query, attrs uintptr) int32
	itemDelete     func(query uintptr) int32
	itemModifyData func(itemRef uintptr, attrList uintptr, length uint32, data *byte) int32 // optional; nil if symbol unavailable
	errorMessage   func(status int32, reserved uintptr) uintptr
	copyDefault    func(keychain *uintptr) int32 // optional; nil if symbol unavailable

	keyCB, valueCB                              uintptr // CFDictionary callback structs, by address
	cfTrue                                      uintptr
	class, genericPassword                      uintptr
	service, account, label, valueData          uintptr
	returnData, returnRef, matchLimit, limitOne uintptr
}

// emptySecretByte supplies a non-NULL data pointer for length-0 calls to
// SecKeychainItemModifyAttributesAndData, which treats NULL data as "do not
// modify" rather than clearing the item's payload to 0 bytes.
var emptySecretByte byte

// loadGlobal reads a framework's exported pointer constant from its symbol address.
func loadGlobal(lib uintptr, name string) (uintptr, error) {
	addr, err := purego.Dlsym(lib, name)
	if err != nil {
		return 0, err
	}
	return **(**uintptr)(unsafe.Pointer(&addr)), nil
}

// registerSym binds a framework symbol to fptr without panicking if missing.
func registerSym(fptr any, lib uintptr, name string) error {
	sym, err := purego.Dlsym(lib, name)
	if err != nil {
		return fmt.Errorf("missing symbol %s: %w", name, err)
	}
	purego.RegisterFunc(fptr, sym)
	return nil
}

var loadSecurity = sync.OnceValues(func() (*security, error) {
	sec, err := purego.Dlopen(frameworkSecurity, purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return nil, fmt.Errorf("load Security.framework: %w", err)
	}
	cf, err := purego.Dlopen(frameworkCoreFoundation, purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return nil, fmt.Errorf("load CoreFoundation.framework: %w", err)
	}
	s := &security{}
	for _, fn := range []struct {
		fptr any
		lib  uintptr
		name string
	}{
		{&s.cfStringCreate, cf, "CFStringCreateWithBytes"},
		{&s.cfDataCreate, cf, "CFDataCreate"},
		{&s.cfDataLength, cf, "CFDataGetLength"},
		{&s.cfDataBytes, cf, "CFDataGetBytePtr"},
		{&s.cfDictionaryCreate, cf, "CFDictionaryCreate"},
		{&s.cfRelease, cf, "CFRelease"},
		{&s.cfStringUTF8, cf, "CFStringGetCString"},
		{&s.itemAdd, sec, "SecItemAdd"},
		{&s.itemCopy, sec, "SecItemCopyMatching"},
		{&s.itemUpdate, sec, "SecItemUpdate"},
		{&s.itemDelete, sec, "SecItemDelete"},
		{&s.errorMessage, sec, "SecCopyErrorMessageString"},
	} {
		if err := registerSym(fn.fptr, fn.lib, fn.name); err != nil {
			return nil, err
		}
	}
	// Optional symbol for checking whether a default login keychain exists.
	if sym, err := purego.Dlsym(sec, "SecKeychainCopyDefault"); err == nil && sym != 0 {
		purego.RegisterFunc(&s.copyDefault, sym)
	}
	// Optional symbol for in-place 0-byte password updates on the file-based
	// login keychain (preserving existing items and ACLs).
	if sym, err := purego.Dlsym(sec, "SecKeychainItemModifyAttributesAndData"); err == nil && sym != 0 {
		purego.RegisterFunc(&s.itemModifyData, sym)
	}

	if s.keyCB, err = purego.Dlsym(cf, "kCFTypeDictionaryKeyCallBacks"); err != nil {
		return nil, err
	}
	if s.valueCB, err = purego.Dlsym(cf, "kCFTypeDictionaryValueCallBacks"); err != nil {
		return nil, err
	}
	for _, g := range []struct {
		lib  uintptr
		name string
		to   *uintptr
	}{
		{cf, "kCFBooleanTrue", &s.cfTrue},
		{sec, "kSecClass", &s.class},
		{sec, "kSecClassGenericPassword", &s.genericPassword},
		{sec, "kSecAttrService", &s.service},
		{sec, "kSecAttrAccount", &s.account},
		{sec, "kSecAttrLabel", &s.label},
		{sec, "kSecValueData", &s.valueData},
		{sec, "kSecReturnData", &s.returnData},
		{sec, "kSecReturnRef", &s.returnRef},
		{sec, "kSecMatchLimit", &s.matchLimit},
		{sec, "kSecMatchLimitOne", &s.limitOne},
	} {
		v, err := loadGlobal(g.lib, g.name)
		if err != nil || v == 0 {
			return nil, fmt.Errorf("Security/CoreFoundation missing symbol %s", g.name)
		}
		*g.to = v
	}
	return s, nil
})

// cfString creates a CFString from v; the caller must release it via cfRelease.
func (s *security) cfString(v string) uintptr {
	b := []byte(v)
	var ref uintptr
	if len(b) == 0 {
		var zero byte
		ref = s.cfStringCreate(0, &zero, 0, kCFStringEncodingUTF8, false)
	} else {
		ref = s.cfStringCreate(0, &b[0], len(b), kCFStringEncodingUTF8, false)
		runtime.KeepAlive(b)
	}
	return ref
}

// cfData creates a CFData from v; the caller must release it via cfRelease.
// The transient Go byte copy is zeroed before returning.
func (s *security) cfData(v string) uintptr {
	b := []byte(v)
	defer clear(b)
	var ref uintptr
	if len(b) == 0 {
		var zero byte
		ref = s.cfDataCreate(0, &zero, 0)
	} else {
		ref = s.cfDataCreate(0, &b[0], len(b))
		runtime.KeepAlive(b)
	}
	return ref
}

// dict builds a CFDictionary from alternating key, value pairs; the caller
// must release it via cfRelease. The dictionary retains its keys and values.
func (s *security) dict(pairs ...uintptr) uintptr {
	n := len(pairs) / 2
	if n == 0 {
		return s.cfDictionaryCreate(0, nil, nil, 0, s.keyCB, s.valueCB)
	}
	keys, values := make([]uintptr, n), make([]uintptr, n)
	for i := range n {
		keys[i], values[i] = pairs[2*i], pairs[2*i+1]
	}
	ref := s.cfDictionaryCreate(0, &keys[0], &values[0], n, s.keyCB, s.valueCB)
	runtime.KeepAlive(keys)
	runtime.KeepAlive(values)
	return ref
}

// statusError translates a Security framework OSStatus into a Go error,
// wrapping sentinel errors where applicable.
func (s *security) statusError(op string, status int32) error {
	var msg string
	if ref := s.errorMessage(status, 0); ref != 0 {
		buf := make([]byte, 512)
		if s.cfStringUTF8(ref, &buf[0], len(buf), kCFStringEncodingUTF8) {
			for i, c := range buf {
				if c == 0 {
					msg = string(buf[:i])
					break
				}
			}
		}
		s.cfRelease(ref)
	}
	detail := fmt.Sprintf("OSStatus %d", status)
	if msg != "" {
		detail = fmt.Sprintf("%s (%d)", msg, status)
	}
	switch status {
	case errSecItemNotFound:
		return ErrNotFound
	case errSecUserCanceled, errSecAuthFailed:
		return fmt.Errorf("%w: macOS Keychain %s: %s", ErrDenied, op, detail)
	case errSecInteractionNotAllowed, errSecInteractionRequired, errSecInDarkWake:
		return fmt.Errorf("%w: macOS Keychain %s: %s", ErrLocked, op, detail)
	case errSecNoSuchKeychain, errSecNotAvailable, errSecNoDefaultKeychain:
		return fmt.Errorf("%w: macOS Keychain %s: %s", ErrUnavailable, op, detail)
	case errSecDataTooLarge:
		return fmt.Errorf("%w: macOS Keychain %s: %s", ErrTooLarge, op, detail)
	default:
		return fmt.Errorf("macOS Keychain %s: %s", op, detail)
	}
}

type macKeychain struct{ s *security }

func openSystem(ctx context.Context, _ config) (Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, mapContextErr(err)
	}
	s, err := loadSecurity()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	k := macKeychain{s}
	if err := k.probe(); err != nil {
		if errors.Is(err, ErrUnavailable) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return k, nil
}

// probe verifies that a default keychain is present and searchable without
// requesting kSecReturnData (so even if the probe item existed, no secret
// decryption or interactive ACL prompt would be triggered).
func (k macKeychain) probe() error {
	s := k.s
	if s.copyDefault != nil {
		var kc uintptr
		st := s.copyDefault(&kc)
		if kc != 0 {
			s.cfRelease(kc)
		}
		if st != errSecSuccess {
			return s.statusError("probe default keychain", st)
		}
	}
	q, free, err := k.query(darwinProbeService, darwinProbeAccount, s.matchLimit, s.limitOne)
	if err != nil {
		return err
	}
	defer free()
	switch st := s.itemCopy(q, nil); st {
	case errSecSuccess, errSecItemNotFound:
		return nil
	default:
		return s.statusError("probe", st)
	}
}

func (macKeychain) Name() string { return "macOS Keychain" }

// query builds a generic-password CFDictionary for (service, account) with
// optional extra key/value pairs. Call the returned cleanup function when done.
func (k macKeychain) query(service, account string, more ...uintptr) (uintptr, func(), error) {
	s := k.s
	svc := s.cfString(service)
	if svc == 0 {
		return 0, nil, errors.New("macOS Keychain: failed to allocate CFString for service")
	}
	acc := s.cfString(account)
	if acc == 0 {
		s.cfRelease(svc)
		return 0, nil, errors.New("macOS Keychain: failed to allocate CFString for account")
	}
	pairs := make([]uintptr, 0, 6+len(more))
	pairs = append(pairs, s.class, s.genericPassword, s.service, svc, s.account, acc)
	pairs = append(pairs, more...)
	q := s.dict(pairs...)
	if q == 0 {
		s.cfRelease(acc)
		s.cfRelease(svc)
		return 0, nil, errors.New("macOS Keychain: failed to allocate CFDictionary")
	}
	return q, func() {
		s.cfRelease(q)
		s.cfRelease(acc)
		s.cfRelease(svc)
	}, nil
}

func (k macKeychain) Get(ctx context.Context, service, account string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", mapContextErr(err)
	}
	if err := validateKey(service, account); err != nil {
		return "", err
	}
	s := k.s
	q, free, err := k.query(service, account, s.returnData, s.cfTrue, s.matchLimit, s.limitOne)
	if err != nil {
		return "", err
	}
	defer free()
	var out uintptr
	switch st := s.itemCopy(q, &out); st {
	case errSecSuccess:
	case errSecItemNotFound:
		return "", ErrNotFound
	default:
		return "", s.statusError("read", st)
	}
	if out == 0 {
		return "", nil
	}
	defer s.cfRelease(out)
	n := s.cfDataLength(out)
	if n <= 0 {
		return "", nil
	}
	ptr := s.cfDataBytes(out)
	if ptr == nil {
		return "", nil
	}
	return string(unsafe.Slice(ptr, n)), nil
}

func (k macKeychain) Set(ctx context.Context, service, account, value string) error {
	if err := ctx.Err(); err != nil {
		return mapContextErr(err)
	}
	if err := validateKey(service, account); err != nil {
		return err
	}
	s := k.s
	data := s.cfData(value)
	if data == 0 {
		return errors.New("macOS Keychain: failed to allocate CFData")
	}
	defer s.cfRelease(data)

	label := s.cfString(service + ": " + account)
	if label == 0 {
		return errors.New("macOS Keychain: failed to allocate CFString for label")
	}
	defer s.cfRelease(label)

	add, freeAdd, err := k.query(service, account, s.valueData, data, s.label, label)
	if err != nil {
		return err
	}
	defer freeAdd()

	if len(value) == 0 {
		return k.setEmpty(service, account, add)
	}

	q, free, err := k.query(service, account)
	if err != nil {
		return err
	}
	defer free()

	attrs := s.dict(s.valueData, data)
	if attrs == 0 {
		return errors.New("macOS Keychain: failed to allocate attributes CFDictionary")
	}
	defer s.cfRelease(attrs)

	// Bounded retry loop handles concurrent create/delete races.
	var lastStatus int32
	for range 3 {
		switch st := s.itemUpdate(q, attrs); st {
		case errSecSuccess:
			return nil
		case errSecItemNotFound:
		default:
			return s.statusError("write", st)
		}

		switch st := s.itemAdd(add, 0); st {
		case errSecSuccess:
			return nil
		case errSecDuplicateItem:
			lastStatus = st
			continue
		default:
			return s.statusError("write", st)
		}
	}
	return s.statusError("write", lastStatus)
}

// setEmpty stores a zero-length secret without deleting an existing item.
//
// On macOS's file-based login keychain, SecItemUpdate with a 0-byte CFData
// silently leaves the existing password bytes unchanged because
// CFDataGetBytePtr returns NULL for length 0 and the underlying
// SecKeychainItemModifyAttributesAndData treats NULL data as "do not modify".
// Looking up the existing item's SecKeychainItemRef via kSecReturnRef and
// invoking SecKeychainItemModifyAttributesAndData directly with length 0 and a
// non-NULL pointer updates the payload in place, preserving the item and its
// ACL (and leaving the original value intact on failure).
func (k macKeychain) setEmpty(service, account string, add uintptr) error {
	s := k.s
	refQuery, freeRef, err := k.query(service, account, s.returnRef, s.cfTrue, s.matchLimit, s.limitOne)
	if err != nil {
		return err
	}
	defer freeRef()

	var lastStatus int32
	for range 3 {
		if s.itemModifyData != nil {
			var itemRef uintptr
			switch st := s.itemCopy(refQuery, &itemRef); st {
			case errSecSuccess:
				if itemRef == 0 {
					return errors.New("macOS Keychain write: SecItemCopyMatching returned nil item reference")
				}
				st = s.itemModifyData(itemRef, 0, 0, &emptySecretByte)
				s.cfRelease(itemRef)
				switch st {
				case errSecSuccess:
					return nil
				case errSecItemNotFound:
					// Item disappeared concurrently; fall through to SecItemAdd.
				default:
					return s.statusError("write", st)
				}
			case errSecItemNotFound:
				// Does not exist yet; create via SecItemAdd below.
			default:
				return s.statusError("write", st)
			}
		}

		switch st := s.itemAdd(add, 0); st {
		case errSecSuccess:
			return nil
		case errSecDuplicateItem:
			if s.itemModifyData == nil {
				return fmt.Errorf("%w: macOS Keychain cannot update an existing item to an empty value without SecKeychainItemModifyAttributesAndData", ErrUnsupported)
			}
			lastStatus = st
			continue
		default:
			return s.statusError("write", st)
		}
	}
	return s.statusError("write", lastStatus)
}

func (k macKeychain) Delete(ctx context.Context, service, account string) error {
	if err := ctx.Err(); err != nil {
		return mapContextErr(err)
	}
	if err := validateKey(service, account); err != nil {
		return err
	}
	s := k.s
	q, free, err := k.query(service, account)
	if err != nil {
		return err
	}
	defer free()

	switch st := s.itemDelete(q); st {
	case errSecSuccess:
		return nil
	case errSecItemNotFound:
		return ErrNotFound
	default:
		return s.statusError("delete", st)
	}
}
