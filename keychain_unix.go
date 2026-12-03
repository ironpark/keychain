//go:build (linux && !android) || freebsd || netbsd || openbsd || dragonfly

package keychain

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"

	"github.com/ironpark/keychain/internal/secretservice"
)

// On Linux and the BSDs the store is the desktop's freedesktop.org Secret
// Service (GNOME Keyring, KWallet, KeePassXC, etc.) reached over the
// session D-Bus using our pure-Go wire client — no cgo and no external
// D-Bus or keyring dependencies.
//
// Each operation dials a fresh session bus connection bound to ctx and
// closes it on return so long-lived daemons never hold stale connections
// across keyring daemon restarts or leak blocked goroutines on cancellation.

type secretServiceStore struct {
	busPath string
}

func openSystem(ctx context.Context, _ config) (Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, mapContextErr(err)
	}
	uid := os.Geteuid()
	paths := secretservice.SessionBusPaths(os.Getenv, fileExists, uid, runtime.GOOS == "linux")
	if len(paths) == 0 {
		return nil, fmt.Errorf("%w: no D-Bus session bus found (DBUS_SESSION_BUS_ADDRESS, $XDG_RUNTIME_DIR/bus, and /run/user/%d/bus are unavailable)", ErrUnavailable, uid)
	}
	var lastErr error
	for _, busPath := range paths {
		s := &secretServiceStore{busPath: busPath}
		err := s.withClient(ctx, func(c *secretservice.Client) error {
			return c.Probe(ctx)
		})
		if err == nil {
			return s, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	mapped := mapSecretServiceError(lastErr)
	if !errors.Is(mapped, ErrUnavailable) && !errors.Is(mapped, ErrTimeout) && !errors.Is(mapped, context.Canceled) {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, mapped)
	}
	return nil, mapped
}

func (s *secretServiceStore) Name() string { return "Secret Service" }

func (s *secretServiceStore) Get(ctx context.Context, service, account string) (string, error) {
	if err := validateKey(service, account); err != nil {
		return "", err
	}
	var val string
	err := s.withClient(ctx, func(c *secretservice.Client) error {
		var err error
		val, err = c.Get(ctx, service, account)
		return err
	})
	if err != nil {
		return "", mapSecretServiceError(err)
	}
	return val, nil
}

func (s *secretServiceStore) Set(ctx context.Context, service, account, value string) error {
	if err := validateKey(service, account); err != nil {
		return err
	}
	err := s.withClient(ctx, func(c *secretservice.Client) error {
		return c.Set(ctx, service, account, value)
	})
	if errors.Is(err, secretservice.ErrNotFound) {
		// Store.Set must never return keychain.ErrNotFound ("secret not found")
		// when a collection or session disappears mid-write.
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return mapSecretServiceError(err)
}

func (s *secretServiceStore) Delete(ctx context.Context, service, account string) error {
	if err := validateKey(service, account); err != nil {
		return err
	}
	err := s.withClient(ctx, func(c *secretservice.Client) error {
		return c.Delete(ctx, service, account)
	})
	return mapSecretServiceError(err)
}

func (s *secretServiceStore) withClient(ctx context.Context, fn func(*secretservice.Client) error) error {
	var dialer net.Dialer
	rawConn, err := dialer.DialContext(ctx, "unix", s.busPath)
	if err != nil {
		if ctx.Err() != nil {
			return mapContextErr(ctx.Err())
		}
		if isTimeoutErr(err) {
			return fmt.Errorf("%w: dial session bus %q: %v", secretservice.ErrTimeout, s.busPath, err)
		}
		return fmt.Errorf("%w: dial session bus %q: %v", secretservice.ErrUnavailable, s.busPath, err)
	}
	stop := context.AfterFunc(ctx, func() {
		_ = rawConn.Close()
	})
	defer stop()

	bus, err := secretservice.Dial(ctx, rawConn, os.Geteuid())
	if err != nil {
		_ = rawConn.Close()
		if ctx.Err() != nil {
			return mapContextErr(ctx.Err())
		}
		if errors.Is(err, secretservice.ErrTimeout) || isTimeoutErr(err) {
			return fmt.Errorf("%w: %v", secretservice.ErrTimeout, err)
		}
		return fmt.Errorf("%w: %v", secretservice.ErrUnavailable, err)
	}
	defer bus.Close()
	err = fn(secretservice.NewClient(bus))
	if err != nil && ctx.Err() != nil {
		return mapContextErr(ctx.Err())
	}
	return err
}

func mapSecretServiceError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		if errors.Is(err, ErrTimeout) {
			return err
		}
		return fmt.Errorf("%w: %w", ErrTimeout, err)
	case errors.Is(err, context.Canceled):
		return err
	case errors.Is(err, secretservice.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, secretservice.ErrDenied):
		return fmt.Errorf("%w: %v", ErrDenied, err)
	case errors.Is(err, secretservice.ErrLocked):
		return fmt.Errorf("%w: %v", ErrLocked, err)
	case errors.Is(err, secretservice.ErrUnavailable):
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	case errors.Is(err, secretservice.ErrTimeout):
		return fmt.Errorf("%w: %v", ErrTimeout, err)
	case errors.Is(err, secretservice.ErrTooLarge):
		return fmt.Errorf("%w: %v", ErrTooLarge, err)
	default:
		return err
	}
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
