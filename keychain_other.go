//go:build !(darwin && !ios) && !windows && !((linux && !android) || freebsd || netbsd || openbsd || dragonfly)

package keychain

func openSystem(_ config) (Store, error) {
	return nil, ErrUnsupported
}
