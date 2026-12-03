package secretservice

import (
	"bufio"
	"context"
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

// Conn is a D-Bus client connection supporting context-aware method calls
// and signal watches over any net.Conn (typically a Unix domain socket).
type Conn struct {
	c net.Conn
	r *bufio.Reader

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
func Dial(ctx context.Context, conn net.Conn, uid int) (*Conn, error) {
	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		return nil, mapCtxErr(err)
	}
	b := &Conn{
		c:     conn,
		r:     bufio.NewReader(conn),
		calls: make(map[uint32]chan *Message),
		done:  make(chan struct{}),
	}
	if err := b.auth(ctx, uid); err != nil {
		_ = conn.Close()
		return nil, err
	}
	go b.readLoop()
	if _, err := b.Call(ctx, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", ""); err != nil {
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

func mapCtxErr(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", ErrTimeout, err)
	}
	return err
}

// interruptOnCancel registers a context.AfterFunc that invokes abort when
// ctx is canceled or exceeds its deadline (guaranteeing ctx.Err() != nil
// before abort runs). The returned cleanup unregisters the callback and,
// if it already started, waits for it to finish so the caller can safely
// clear deadlines without racing.
func interruptOnCancel(ctx context.Context, abort func()) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		abort()
	})
	return func() {
		if !stop() {
			<-done
		}
	}
}

func (b *Conn) auth(ctx context.Context, uid int) error {
	if err := ctx.Err(); err != nil {
		return mapCtxErr(err)
	}
	cleanup := interruptOnCancel(ctx, func() {
		_ = b.c.SetDeadline(time.Now())
	})
	defer func() {
		cleanup()
		_ = b.c.SetDeadline(time.Time{})
	}()

	if err := writeAuthNul(b.c); err != nil {
		if ctx.Err() != nil {
			return mapCtxErr(ctx.Err())
		}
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
			if ctx.Err() != nil {
				return mapCtxErr(ctx.Err())
			}
			return err
		}
		ok, reply, err := b.readAuthResponse()
		if err != nil {
			if ctx.Err() != nil {
				return mapCtxErr(ctx.Err())
			}
			return err
		}
		if ok {
			if _, err := b.c.Write([]byte("BEGIN\r\n")); err != nil {
				if ctx.Err() != nil {
					return mapCtxErr(ctx.Err())
				}
				return err
			}
			return nil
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

func (b *Conn) send(ctx context.Context, m *Message, register func(serial uint32)) error {
	b.wmu.Lock()
	defer b.wmu.Unlock()
	if err := ctx.Err(); err != nil {
		return mapCtxErr(err)
	}
	serial := b.serial.Add(1)
	data, err := m.Marshal(serial)
	if err != nil {
		return err
	}
	if register != nil {
		register(serial)
	}
	cleanup := interruptOnCancel(ctx, func() {
		_ = b.c.SetWriteDeadline(time.Now())
	})
	_, err = b.c.Write(data)
	cleanup()
	_ = b.c.SetWriteDeadline(time.Time{})
	if err != nil {
		b.close(err)
		if ctx.Err() != nil {
			return mapCtxErr(ctx.Err())
		}
	}
	return err
}

// Call invokes a D-Bus method and waits for its reply or context cancellation.
func (b *Conn) Call(ctx context.Context, dest, objPath, iface, member, sig string, args ...any) (*Message, error) {
	if err := ctx.Err(); err != nil {
		return nil, mapCtxErr(err)
	}
	if err := b.closedErr(); err != nil {
		if ctx.Err() != nil {
			return nil, mapCtxErr(ctx.Err())
		}
		return nil, err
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
	err := b.send(ctx, m, func(s uint32) {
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
		if ctx.Err() != nil {
			return nil, mapCtxErr(ctx.Err())
		}
		return nil, b.closedErr()
	case <-ctx.Done():
		b.mu.Lock()
		delete(b.calls, serial)
		b.mu.Unlock()
		return nil, mapCtxErr(ctx.Err())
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
// D-Bus session bus, in preference order, from DBUS_SESSION_BUS_ADDRESS,
// $XDG_RUNTIME_DIR/bus, and /run/user/<uid>/bus (when uid >= 0).
//
// When allowAbstract is true (Linux), unix:abstract=... entries are
// included with a leading "@" suitable for net.Dial("unix", ...). On BSDs
// where abstract Unix sockets do not exist, pass allowAbstract=false.
func SessionBusPaths(getenv func(string) string, exists func(string) bool, uid int, allowAbstract bool) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(p string) {
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	get := func(k string) string {
		if getenv == nil {
			return ""
		}
		return getenv(k)
	}

	if addr := get("DBUS_SESSION_BUS_ADDRESS"); addr != "" {
		for _, cand := range ParseBusAddresses(addr, get, allowAbstract) {
			if strings.HasPrefix(cand, "@") || exists(cand) {
				add(cand)
			}
		}
	}
	// Always append $XDG_RUNTIME_DIR/bus and /run/user/<uid>/bus as deduplicated
	// final fallbacks so sessions with a stale DBUS_SESSION_BUS_ADDRESS (e.g.
	// re-attached tmux), an unreachable abstract socket, or minimal-environment
	// launchers (neither DBUS_SESSION_BUS_ADDRESS nor XDG_RUNTIME_DIR set) can
	// still reach a live session bus.
	if dir := get("XDG_RUNTIME_DIR"); dir != "" {
		if p := path.Join(dir, "bus"); exists(p) {
			add(p)
		}
	}
	if uid >= 0 {
		if p := fmt.Sprintf("/run/user/%d/bus", uid); exists(p) {
			add(p)
		}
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
