//go:build !freebsd && !dragonfly

package secretservice

import "net"

// writeAuthNul writes the initial D-Bus SASL NUL byte. On Linux, NetBSD,
// and OpenBSD the kernel supplies peer credentials via SO_PEERCRED /
// LOCAL_PEEREID without ancillary messages.
func writeAuthNul(conn net.Conn) error {
	_, err := conn.Write([]byte{0})
	return err
}
