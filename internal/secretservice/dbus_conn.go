package secretservice

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// BusError is a D-Bus ERROR reply from a peer or the bus daemon.
type BusError struct {
	Name    string
	Message string
}

func (e *BusError) Error() string {
	if e.Message == "" {
		return e.Name
	}
	return e.Name + ": " + e.Message
}

type signalWatcher struct {
	id    uint64
	match func(*Message) bool
	ch    chan *Message
}

// Conn is a D-Bus client connection supporting method calls and signal
// watches over any net.Conn (typically a Unix domain socket).
//
// A zero deadline disables per-operation timeouts.
type Conn struct {
	c        net.Conn
	r        *bufio.Reader
	deadline time.Time

	wmu    sync.Mutex
	serial atomic.Uint32

	mu       sync.Mutex
	calls    map[uint32]chan *Message
	watchers []*signalWatcher
	nextID   uint64
	err      error
	done     chan struct{}
}

// Dial authenticates on conn using SASL EXTERNAL (for uid), starts the
// reader loop, and performs the mandatory org.freedesktop.DBus.Hello call.
// If deadline is non-zero, all operations on the returned Conn share that
// overall deadline; a zero deadline disables timeouts.
func Dial(conn net.Conn, uid int, deadline time.Time) (*Conn, error) {
	b := &Conn{
		c:        conn,
		r:        bufio.NewReader(conn),
		deadline: deadline,
		calls:    make(map[uint32]chan *Message),
		done:     make(chan struct{}),
	}
	if err := b.auth(uid); err != nil {
		_ = conn.Close()
		return nil, err
	}
	go b.readLoop()
	if _, err := b.Call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", ""); err != nil {
		b.close(err)
		return nil, err
	}
	return b, nil
}

// Close closes the underlying connection and wakes any waiting callers.
func (b *Conn) Close() error {
	b.close(errors.New("dbus: connection closed"))
	return nil
}

// expired reports whether the connection's overall deadline has passed.
func (b *Conn) expired() bool {
	return !b.deadline.IsZero() && !time.Now().Before(b.deadline)
}

func (b *Conn) remaining() (time.Duration, bool) {
	if b.deadline.IsZero() {
		return 0, false
	}
	return time.Until(b.deadline), true
}

func (b *Conn) auth(uid int) error {
	if !b.deadline.IsZero() {
		if b.expired() {
			return ErrTimeout
		}
		_ = b.c.SetDeadline(b.deadline)
		defer b.c.SetDeadline(time.Time{})
	}

	if err := writeAuthNul(b.c); err != nil {
		return err
	}

	// Try EXTERNAL with explicit hex(uid) first, then fall back to empty
	// authzid ("AUTH EXTERNAL\r\n" -> "DATA\r\n") on REJECTED to support
	// Linux user namespaces / rootless containers where inside-namespace
	// euid differs from host SO_PEERCRED.
	uidHex := hex.EncodeToString([]byte(strconv.Itoa(uid)))
	attempts := []string{
		"AUTH EXTERNAL " + uidHex + "\r\n",
		"AUTH EXTERNAL\r\n",
	}
	var lastReply string
	for _, cmd := range attempts {
		if _, err := b.c.Write([]byte(cmd)); err != nil {
			return err
		}
		ok, reply, err := b.readAuthResponse()
		if err != nil {
			return err
		}
		if ok {
			_, err = b.c.Write([]byte("BEGIN\r\n"))
			return err
		}
		lastReply = reply
	}
	return fmt.Errorf("dbus: authentication refused: %s", lastReply)
}

// readAuthResponse reads one SASL response cycle (handling optional DATA
// challenges per RFC 4422 / D-Bus auth protocol).
func (b *Conn) readAuthResponse() (bool, string, error) {
	for range 4 {
		line, err := b.r.ReadString('\n')
		if err != nil {
			return false, "", err
		}
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "OK "):
			return true, trimmed, nil
		case trimmed == "DATA" || strings.HasPrefix(trimmed, "DATA "):
			if _, err := b.c.Write([]byte("DATA\r\n")); err != nil {
				return false, "", err
			}
		default:
			return false, trimmed, nil
		}
	}
	return false, "too many DATA challenges", nil
}

func (b *Conn) send(m *Message, register func(serial uint32)) error {
	b.wmu.Lock()
	defer b.wmu.Unlock()
	if b.expired() {
		return ErrTimeout
	}
	serial := b.serial.Add(1)
	data, err := m.Marshal(serial)
	if err != nil {
		return err
	}
	if register != nil {
		register(serial)
	}
	if !b.deadline.IsZero() {
		_ = b.c.SetWriteDeadline(b.deadline)
		defer b.c.SetWriteDeadline(time.Time{})
	}
	_, err = b.c.Write(data)
	if err != nil {
		b.close(err)
	}
	return err
}

// Call invokes a D-Bus method and waits for its reply or overall deadline.
func (b *Conn) Call(dest, objPath, iface, member, sig string, args ...any) (*Message, error) {
	if err := b.closedErr(); err != nil {
		return nil, err
	}
	if b.expired() {
		return nil, fmt.Errorf("%w: %s.%s", ErrTimeout, iface, member)
	}
	reply := make(chan *Message, 1)
	var serial uint32
	m := &Message{
		Type:      MsgCall,
		Dest:      dest,
		Path:      objPath,
		Interface: iface,
		Member:    member,
		Sig:       sig,
		Body:      args,
	}
	err := b.send(m, func(s uint32) {
		serial = s
		b.mu.Lock()
		b.calls[s] = reply
		b.mu.Unlock()
	})
	if err != nil {
		b.mu.Lock()
		delete(b.calls, serial)
		b.mu.Unlock()
		return nil, err
	}

	var timerCh <-chan time.Time
	if rem, hasDeadline := b.remaining(); hasDeadline {
		if rem <= 0 {
			b.mu.Lock()
			delete(b.calls, serial)
			b.mu.Unlock()
			return nil, fmt.Errorf("%w: %s.%s", ErrTimeout, iface, member)
		}
		timer := time.NewTimer(rem)
		defer timer.Stop()
		timerCh = timer.C
	}

	select {
	case r := <-reply:
		if r.Type == MsgError {
			var msg string
			if len(r.Body) > 0 {
				msg, _ = r.Body[0].(string)
			}
			return nil, &BusError{Name: r.ErrorName, Message: msg}
		}
		return r, nil
	case <-b.done:
		return nil, b.closedErr()
	case <-timerCh:
		b.mu.Lock()
		delete(b.calls, serial)
		b.mu.Unlock()
		return nil, fmt.Errorf("%w: %s.%s", ErrTimeout, iface, member)
	}
}

// Watch registers a listener for incoming D-Bus signals matching pred.
// Call the returned cancel function to unregister.
func (b *Conn) Watch(pred func(*Message) bool) (<-chan *Message, func()) {
	ch := make(chan *Message, 4)
	b.mu.Lock()
	b.nextID++
	id := b.nextID
	b.watchers = append(b.watchers, &signalWatcher{id: id, match: pred, ch: ch})
	b.mu.Unlock()

	cancel := func() {
		b.mu.Lock()
		for i, w := range b.watchers {
			if w.id == id {
				b.watchers = append(b.watchers[:i], b.watchers[i+1:]...)
				break
			}
		}
		b.mu.Unlock()
	}
	return ch, cancel
}

// Done is closed when the connection terminates.
func (b *Conn) Done() <-chan struct{} { return b.done }

func (b *Conn) readLoop() {
	for {
		m, err := ReadMessage(b.r)
		if err != nil {
			b.close(err)
			return
		}
		switch m.Type {
		case MsgReturn, MsgError:
			b.mu.Lock()
			reply := b.calls[m.ReplySerial]
			delete(b.calls, m.ReplySerial)
			b.mu.Unlock()
			if reply != nil {
				reply <- m
			}
		case MsgSignal:
			b.mu.Lock()
			for _, w := range b.watchers {
				if w.match == nil || w.match(m) {
					select {
					case w.ch <- m:
					default:
					}
				}
			}
			b.mu.Unlock()
		}
	}
}

func (b *Conn) close(err error) {
	b.mu.Lock()
	if b.err != nil {
		b.mu.Unlock()
		return
	}
	b.err = err
	close(b.done)
	b.mu.Unlock()
	_ = b.c.Close()
}

func (b *Conn) closedErr() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err
}

// SessionBusPaths returns candidate Unix socket addresses for the user's
// D-Bus session bus, in preference order, from DBUS_SESSION_BUS_ADDRESS
// and $XDG_RUNTIME_DIR/bus.
//
// When allowAbstract is true (Linux), unix:abstract=... entries are
// included with a leading "@" suitable for net.Dial("unix", ...). On BSDs
// where abstract Unix sockets do not exist, pass allowAbstract=false.
func SessionBusPaths(getenv func(string) string, exists func(string) bool, allowAbstract bool) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(p string) {
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}

	runtimeBus := func() string {
		if dir := getenv("XDG_RUNTIME_DIR"); dir != "" {
			if p := path.Join(dir, "bus"); exists(p) {
				return p
			}
		}
		return ""
	}

	if addr := getenv("DBUS_SESSION_BUS_ADDRESS"); addr != "" {
		for _, cand := range ParseBusAddresses(addr, getenv, allowAbstract) {
			if strings.HasPrefix(cand, "@") || exists(cand) {
				add(cand)
			}
		}
	}
	// Fall back to $XDG_RUNTIME_DIR/bus if DBUS_SESSION_BUS_ADDRESS was
	// unset or yielded no usable Unix socket (e.g. "autolaunch:" or
	// "unix:runtime=yes").
	if len(out) == 0 {
		add(runtimeBus())
	}
	return out
}

// ParseBusAddresses extracts all unix socket candidates from a
// semicolon-separated D-Bus address string.
func ParseBusAddresses(addr string, getenv func(string) string, allowAbstract bool) []string {
	var out []string
	for entry := range strings.SplitSeq(addr, ";") {
		rest, ok := strings.CutPrefix(entry, "unix:")
		if !ok {
			continue
		}
		for kv := range strings.SplitSeq(rest, ",") {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			v = unescapeAddress(v)
			switch k {
			case "path":
				if v != "" {
					out = append(out, v)
				}
			case "abstract":
				if allowAbstract && v != "" {
					out = append(out, "@"+v)
				}
			case "runtime":
				if v == "yes" && getenv != nil {
					if dir := getenv("XDG_RUNTIME_DIR"); dir != "" {
						out = append(out, path.Join(dir, "bus"))
					}
				}
			}
		}
	}
	return out
}

func unescapeAddress(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if h, ok := unhex(s[i+1]); ok {
				if l, ok := unhex(s[i+2]); ok {
					b.WriteByte(h<<4 | l)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}
