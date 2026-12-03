//go:build !(darwin && !ios) && !windows && !((linux && !android) || freebsd || netbsd || openbsd || dragonfly)

package keychain

import (
	"context"
	"fmt"
)

func openSystem(_ context.Context, _ config) (Store, error) {
	return nil, fmt.Errorf("%w: %w", ErrUnavailable, ErrUnsupported)
}
