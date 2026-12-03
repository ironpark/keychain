//go:build windows

package keychain

import (
	"context"
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsTargetAndUserLimits(t *testing.T) {
	// 10,500 CJK characters = 31,500 UTF-8 bytes, but only 10,500 UTF-16 code units (<< 32767).
	cjk := strings.Repeat("한", 10500)
	if _, err := credTargetUTF16(cjk, "acct"); err != nil {
		t.Fatalf("10500 CJK chars rejected: %v", err)
	}
	// Exactly 32767 UTF-16 code units ("s" + ":" + 32765 "a"s) is accepted.
	if _, err := credTargetUTF16("s", strings.Repeat("a", maxTargetNameUTF16-2)); err != nil {
		t.Fatalf("exact 32767 target rejected: %v", err)
	}
	// 32768 UTF-16 code units must return ErrTooLarge.
	if _, err := credTargetUTF16("s", strings.Repeat("a", maxTargetNameUTF16-1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("32768 target err = %v, want ErrTooLarge", err)
	}

	cm := credentialManager{}
	ctx := context.Background()

	// Key validation must take precedence over value size limit.
	oversized := strings.Repeat("x", MaxPortableSecretBytes+1)
	if err := cm.Set(ctx, "", "acct", oversized); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Set empty service + oversized value = %v, want ErrInvalid", err)
	}

	// Account > 513 UTF-16 code units must return ErrTooLarge.
	longAcct := strings.Repeat("u", maxUserNameUTF16+1)
	if err := cm.Set(ctx, "svc", longAcct, "val"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Set 514-char account = %v, want ErrTooLarge", err)
	}

	// Oversized secret value must return ErrTooLarge.
	if err := cm.Set(ctx, "svc", "acct", oversized); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Set oversized value = %v, want ErrTooLarge", err)
	}
}

func TestMapWindowsError(t *testing.T) {
	if err := mapWindowsError("read", windows.ERROR_NOT_FOUND); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ERROR_NOT_FOUND = %v, want ErrNotFound", err)
	}
	if err := mapWindowsError("write", windows.ERROR_CANCELLED); !errors.Is(err, ErrDenied) || !errors.Is(err, windows.ERROR_CANCELLED) {
		t.Fatalf("ERROR_CANCELLED = %v, want ErrDenied+ERROR_CANCELLED", err)
	}
	if err := mapWindowsError("read", errNoSuchLogonSession); !errors.Is(err, ErrUnavailable) || !errors.Is(err, errNoSuchLogonSession) {
		t.Fatalf("errNoSuchLogonSession = %v, want ErrUnavailable+errno", err)
	}
	if err := mapWindowsError("read", windows.Errno(0)); !errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		t.Fatalf("Errno(0) = %v, want ERROR_INVALID_PARAMETER", err)
	}
}
