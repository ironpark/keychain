//go:build (linux && !android) || freebsd || netbsd || openbsd || dragonfly

package keychain

import (
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"time"

	"github.com/ironpark/keychain/internal/secretservice"
)

// On Linux and the BSDs the store is the desktop's freedesktop.org Secret
// Service (GNOME Keyring, KWallet, KeePassXC, etc.) reached over the
// session D-Bus using our pure-Go wire client — no cgo and no external
// D-Bus or keyring dependencies.
//
// Each operation dials a fresh session bus connection with a single overall
// deadline and closes it on return so long-lived daemons never hold stale
// connections across keyring daemon restarts or leak blocked goroutines on
// timeout.

type secretServiceStore struct {
	busPath string
	timeout time.Duration // 0 disables timeouts
}

func openSystem(cfg config) (Store, error) {
	paths := secretservice.SessionBusPaths(os.Getenv, fileExists, runtime.GOOS == "linux")
	if len(paths) == 0 {
		return nil, fmt.Errorf("%w: no D-Bus session bus found (DBUS_SESSION_BUS_ADDRESS and $XDG_RUNTIME_DIR/bus are unavailable)", ErrUnavailable)
	}
	var lastErr error
	for _, busPath := range paths {
		s := &secretServiceStore{busPath: busPath, timeout: cfg.timeout}
		err := s.withClient(func(c *secretservice.Client) error {
			return c.Probe()
		})
		if err == nil {
			return s, nil
		}
		lastErr = err
	}
	mapped := mapSecretServiceError(lastErr)
	if !errors.Is(mapped, ErrUnavailable) && !errors.Is(mapped, ErrTimeout) {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, mapped)
	}
	return nil, mapped
}

func (s *secretServiceStore) Name() string { return "Secret Service" }

func (s *secretServiceStore) Get(service, account string) (string, error) {
	if err := validateKey(service, account); err != nil {
		return "", err
	}
	var val string
	err := s.withClient(func(c *secretservice.Client) error {
		var err error
		val, err = c.Get(service, account)
		return err
	})
	if err != nil {
		return "", mapSecretServiceError(err)
	}
	return val, nil
}

func (s *secretServiceStore) Set(service, account, value string) error {
	if err := validateKey(service, account); err != nil {
		return err
	}
	err := s.withClient(func(c *secretservice.Client) error {
		return c.Set(service, account, value)
	})
	return mapSecretServiceError(err)
}

func (s *secretServiceStore) Delete(service, account string) error {
	if err := validateKey(service, account); err != nil {
		return err
	}
	err := s.withClient(func(c *secretservice.Client) error {
		return c.Delete(service, account)
	})
	return mapSecretServiceError(err)
}

func (s *secretServiceStore) withClient(fn func(*secretservice.Client) error) error {
	var deadline time.Time
	var dialer net.Dialer
	if s.timeout > 0 {
		deadline = time.Now().Add(s.timeout)
		dialer.Deadline = deadline
	}
	rawConn, err := dialer.Dial("unix", s.busPath)
	if err != nil {
		if isTimeoutErr(err) {
			return fmt.Errorf("%w: dial session bus %q: %v", secretservice.ErrTimeout, s.busPath, err)
		}
		return fmt.Errorf("%w: dial session bus %q: %v", secretservice.ErrUnavailable, s.busPath, err)
	}
	bus, err := secretservice.Dial(rawConn, os.Geteuid(), deadline)
	if err != nil {
		_ = rawConn.Close()
		if errors.Is(err, secretservice.ErrTimeout) || isTimeoutErr(err) {
			return fmt.Errorf("%w: %v", secretservice.ErrTimeout, err)
		}
		return fmt.Errorf("%w: %v", secretservice.ErrUnavailable, err)
	}
	defer bus.Close()
	return fn(secretservice.NewClient(bus))
}

func mapSecretServiceError(err error) error {
	if err == nil {
		return nil
	}
	switch {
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
