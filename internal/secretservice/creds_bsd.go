//go:build freebsd || dragonfly

package secretservice

import (
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

// sizeofCmsgcred is sizeof(struct cmsgcred) on FreeBSD and DragonFlyBSD:
// pid_t + uid_t + uid_t + gid_t + short + pad(2) + gid_t[16] = 84 bytes.
const sizeofCmsgcred = 84

// writeAuthNul sends the initial D-Bus NUL byte accompanied by an SCM_CREDS
// ancillary message on Unix domain sockets, which FreeBSD and DragonFlyBSD
// dbus-daemon require for SASL EXTERNAL authentication.
func writeAuthNul(conn net.Conn) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		_, err := conn.Write([]byte{0})
		return err
	}
	oob := make([]byte, unix.CmsgSpace(sizeofCmsgcred))
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	hdr.Level = unix.SOL_SOCKET
	hdr.Type = unix.SCM_CREDS
	hdr.SetLen(unix.CmsgLen(sizeofCmsgcred))
	_, _, err := uc.WriteMsgUnix([]byte{0}, oob, nil)
	return err
}
