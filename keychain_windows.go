//go:build windows

package keychain

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows Credential Manager is reached directly via advapi32.dll
// (CredReadW, CredWriteW, CredDeleteW, CredFree) using generic credentials
// keyed by "<service>:<account>" with CRED_PERSIST_LOCAL_MACHINE, matching
// standard Go tooling (including zalando/go-keyring / danieljoos/wincred).

const (
	credTypeGeneric         = 1
	credPersistLocalMachine = 2

	// Win32 Credential Manager UTF-16 code unit limits (wincred.h):
	// CRED_MAX_GENERIC_TARGET_NAME_LENGTH = 32767
	// CRED_MAX_USERNAME_LENGTH            = 513
	maxTargetNameUTF16 = 32767
	maxUserNameUTF16   = 513

	// ERROR_NO_SUCH_LOGON_SESSION (1312) occurs in non-interactive sessions
	// that do not have an active user logon session for Credential Manager.
	errNoSuchLogonSession = windows.Errno(1312)

	winProbeService = "github.com/ironpark/keychain.probe"
	winProbeAccount = "probe"
)

var (
	advapi32        = windows.NewLazySystemDLL("advapi32.dll")
	procCredReadW   = advapi32.NewProc("CredReadW")
	procCredWriteW  = advapi32.NewProc("CredWriteW")
	procCredDeleteW = advapi32.NewProc("CredDeleteW")
	procCredFree    = advapi32.NewProc("CredFree")
)

// winCredential matches the Win32 CREDENTIALW struct layout on both 32-bit
// and 64-bit Windows (see wincred.h).
type winCredential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

type credentialManager struct{}

func openSystem(ctx context.Context, _ config) (Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, mapContextErr(err)
	}
	for _, p := range []*windows.LazyProc{procCredReadW, procCredWriteW, procCredDeleteW, procCredFree} {
		if err := p.Find(); err != nil {
			return nil, fmt.Errorf("%w: advapi32: %v", ErrUnavailable, err)
		}
	}
	cm := credentialManager{}
	if _, err := cm.Get(ctx, winProbeService, winProbeAccount); err != nil && !errors.Is(err, ErrNotFound) {
		if errors.Is(err, ErrUnavailable) || errors.Is(err, ErrTimeout) || errors.Is(err, context.Canceled) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return cm, nil
}

func (credentialManager) Name() string { return "Windows Credential Manager" }

func credTargetUTF16(service, account string) ([]uint16, error) {
	if err := validateKey(service, account); err != nil {
		return nil, err
	}
	target := service + ":" + account
	u16, err := windows.UTF16FromString(target)
	if err != nil {
		return nil, fmt.Errorf("Windows Credential Manager: invalid target name: %w", err)
	}
	// len(u16)-1 is the UTF-16 code unit count excluding the trailing NUL.
	if len(u16)-1 > maxTargetNameUTF16 {
		return nil, fmt.Errorf("%w: target name is %d UTF-16 code units (Windows limit is %d)", ErrTooLarge, len(u16)-1, maxTargetNameUTF16)
	}
	return u16, nil
}

func (credentialManager) Get(ctx context.Context, service, account string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", mapContextErr(err)
	}
	targetU16, err := credTargetUTF16(service, account)
	if err != nil {
		return "", err
	}
	var cred *winCredential
	r1, _, e1 := procCredReadW.Call(
		uintptr(unsafe.Pointer(&targetU16[0])),
		uintptr(credTypeGeneric),
		0,
		uintptr(unsafe.Pointer(&cred)),
	)
	runtime.KeepAlive(targetU16)
	// Win32 BOOL is 32-bit; inspect only the low 32 bits of r1.
	if uint32(r1) == 0 {
		return "", mapWindowsError("read", e1)
	}
	if cred == nil {
		return "", nil
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(cred)))

	if cred.CredentialBlobSize == 0 || cred.CredentialBlob == nil {
		return "", nil
	}
	return string(unsafe.Slice(cred.CredentialBlob, cred.CredentialBlobSize)), nil
}

func (credentialManager) Set(ctx context.Context, service, account, value string) error {
	if err := ctx.Err(); err != nil {
		return mapContextErr(err)
	}
	if len(value) > MaxPortableSecretBytes {
		return fmt.Errorf("%w: value is %d bytes (Windows Credential Manager limit is %d bytes)", ErrTooLarge, len(value), MaxPortableSecretBytes)
	}
	targetU16, err := credTargetUTF16(service, account)
	if err != nil {
		return err
	}
	var userU16 []uint16
	var userPtr *uint16
	if account != "" {
		userU16, err = windows.UTF16FromString(account)
		if err != nil {
			return fmt.Errorf("Windows Credential Manager: invalid account: %w", err)
		}
		if len(userU16)-1 > maxUserNameUTF16 {
			return fmt.Errorf("%w: account is %d UTF-16 code units (Windows limit is %d)", ErrTooLarge, len(userU16)-1, maxUserNameUTF16)
		}
		userPtr = &userU16[0]
	}

	blob := []byte(value)
	defer clear(blob)
	var blobPtr *byte
	if len(blob) > 0 {
		blobPtr = &blob[0]
	}
	cred := winCredential{
		Type:               credTypeGeneric,
		TargetName:         &targetU16[0],
		CredentialBlobSize: uint32(len(blob)),
		CredentialBlob:     blobPtr,
		Persist:            credPersistLocalMachine,
		UserName:           userPtr,
	}
	r1, _, e1 := procCredWriteW.Call(
		uintptr(unsafe.Pointer(&cred)),
		0,
	)
	runtime.KeepAlive(targetU16)
	runtime.KeepAlive(userU16)
	runtime.KeepAlive(blob)
	runtime.KeepAlive(&cred)
	if uint32(r1) == 0 {
		return mapWindowsError("write", e1)
	}
	return nil
}

func (credentialManager) Delete(ctx context.Context, service, account string) error {
	if err := ctx.Err(); err != nil {
		return mapContextErr(err)
	}
	targetU16, err := credTargetUTF16(service, account)
	if err != nil {
		return err
	}
	r1, _, e1 := procCredDeleteW.Call(
		uintptr(unsafe.Pointer(&targetU16[0])),
		uintptr(credTypeGeneric),
		0,
	)
	runtime.KeepAlive(targetU16)
	if uint32(r1) == 0 {
		return mapWindowsError("delete", e1)
	}
	return nil
}

func mapWindowsError(op string, err error) error {
	if err == nil || errors.Is(err, windows.Errno(0)) {
		err = windows.ERROR_INVALID_PARAMETER
	}
	if errors.Is(err, windows.ERROR_NOT_FOUND) {
		return ErrNotFound
	}
	if errors.Is(err, windows.ERROR_CANCELLED) {
		return fmt.Errorf("%w: Windows Credential Manager %s: %v", ErrDenied, op, err)
	}
	if errors.Is(err, errNoSuchLogonSession) {
		return fmt.Errorf("%w: Windows Credential Manager %s: %v", ErrUnavailable, op, err)
	}
	return fmt.Errorf("Windows Credential Manager %s: %w", op, err)
}
