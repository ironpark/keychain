package secretservice

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeItem struct {
	path        string
	service     string
	account     string
	value       []byte
	contentType string
	extraAttr   bool // simulates libsecret item with extra xdg:schema attribute
}

type fakeSecretServer struct {
	mu               sync.Mutex
	owned            bool
	ownerUniqueName  string
	activatable      []string
	defaultAlias     string
	collections      []string
	items            map[string]*fakeItem
	nextItem         int
	requireUnlock    bool
	dismissUnlock    bool
	failUnlockEmpty  bool
	requireCreate    bool
	dismissCreate    bool
	spoofPrompt      bool
	rejectFirstAuth  bool
	hangMethod       string
	errorMethod      map[string]BusError
	failUnlockTarget map[string]bool
	searchLockedCols map[string]bool
	unlockedTargets  []string
	serverSerial     atomic.Uint32
	sessionsClosed   int
	activeSessions   int
	unlockPromptCnt  int
	lastContentType  string
}

func newFakeSecretServer() *fakeSecretServer {
	return &fakeSecretServer{
		owned:            true,
		ownerUniqueName:  ":1.42",
		defaultAlias:     LoginCollectionPath,
		collections:      []string{LoginCollectionPath},
		items:            make(map[string]*fakeItem),
		errorMethod:      make(map[string]BusError),
		failUnlockTarget: make(map[string]bool),
		searchLockedCols: make(map[string]bool),
	}
}

func (s *fakeSecretServer) start(t *testing.T, ctx context.Context) (*Client, func()) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.serve(serverConn)
	}()

	bus, err := Dial(ctx, clientConn, 1000)
	if err != nil {
		_ = serverConn.Close()
		<-done
		t.Fatalf("Dial fake server: %v", err)
	}
	cleanup := func() {
		_ = bus.Close()
		_ = serverConn.Close()
		<-done
	}
	return NewClient(bus), cleanup
}

func (s *fakeSecretServer) serve(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)

	// SASL EXTERNAL handshake.
	b, err := r.ReadByte()
	if err != nil || b != 0 {
		return
	}
	authed := false
	for !authed {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		trimmed := strings.TrimSpace(line)
		s.mu.Lock()
		rejectFirst := s.rejectFirstAuth
		if rejectFirst {
			s.rejectFirstAuth = false
		}
		s.mu.Unlock()

		if rejectFirst && strings.HasPrefix(trimmed, "AUTH EXTERNAL ") {
			_, _ = conn.Write([]byte("REJECTED EXTERNAL\r\n"))
			continue
		}
		if trimmed == "AUTH EXTERNAL" {
			if _, err := conn.Write([]byte("DATA\r\n")); err != nil {
				return
			}
			dataLine, err := r.ReadString('\n')
			if err != nil || strings.TrimSpace(dataLine) != "DATA" {
				return
			}
			if _, err := conn.Write([]byte("OK 0123456789abcdef\r\n")); err != nil {
				return
			}
			authed = true
			continue
		}
		if strings.HasPrefix(trimmed, "AUTH EXTERNAL ") {
			if _, err := conn.Write([]byte("OK 0123456789abcdef\r\n")); err != nil {
				return
			}
			authed = true
			continue
		}
		return
	}
	line, err := r.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "BEGIN" {
		return
	}

	writeMsg := func(m *Message) {
		data, err := m.Marshal(s.serverSerial.Add(1))
		if err != nil {
			return
		}
		_, _ = conn.Write(data)
	}
	reply := func(req *Message, sig string, body ...any) {
		writeMsg(&Message{
			Type:        MsgReturn,
			ReplySerial: req.Serial,
			Sender:      s.ownerUniqueName,
			Sig:         sig,
			Body:        body,
		})
	}
	replyErr := func(req *Message, name, msg string) {
		writeMsg(&Message{
			Type:        MsgError,
			ReplySerial: req.Serial,
			Sender:      s.ownerUniqueName,
			ErrorName:   name,
			Sig:         "s",
			Body:        []any{msg},
		})
	}

	var pendingPromptResult Variant
	var pendingPromptDismiss bool

	for {
		req, err := ReadMessage(r)
		if err != nil {
			return
		}
		s.mu.Lock()
		hang := s.hangMethod
		injectedErr, hasInjectedErr := s.errorMethod[req.Member]
		s.mu.Unlock()

		if hang != "" && req.Member == hang {
			for {
				if _, err := ReadMessage(r); err != nil {
					return
				}
			}
		}
		if hasInjectedErr {
			replyErr(req, injectedErr.Name, injectedErr.Message)
			continue
		}

		switch req.Interface + "." + req.Member {
		case "org.freedesktop.DBus.Hello":
			reply(req, "s", ":1.99")
		case "org.freedesktop.DBus.NameHasOwner":
			s.mu.Lock()
			owned := s.owned
			s.mu.Unlock()
			reply(req, "b", owned)
		case "org.freedesktop.DBus.GetNameOwner":
			s.mu.Lock()
			owner := s.ownerUniqueName
			s.mu.Unlock()
			reply(req, "s", owner)
		case "org.freedesktop.DBus.ListActivatableNames":
			s.mu.Lock()
			names := append([]string(nil), s.activatable...)
			s.mu.Unlock()
			reply(req, "as", names)
		case "org.freedesktop.DBus.AddMatch", "org.freedesktop.DBus.RemoveMatch":
			reply(req, "")
		case ServiceIface + ".ReadAlias":
			s.mu.Lock()
			alias := s.defaultAlias
			s.mu.Unlock()
			if alias == "" {
				alias = NoPromptPath
			}
			reply(req, "o", alias)
		case "org.freedesktop.DBus.Properties.Get":
			s.mu.Lock()
			cols := append([]string(nil), s.collections...)
			s.mu.Unlock()
			reply(req, "v", Variant{Sig: "ao", Val: cols})
		case ServiceIface + ".CreateCollection":
			s.mu.Lock()
			created := LoginCollectionPath
			s.collections = append(s.collections, created)
			s.defaultAlias = created
			s.mu.Unlock()
			reply(req, "oo", created, NoPromptPath)
		case ServiceIface + ".OpenSession":
			s.mu.Lock()
			s.activeSessions++
			path := fmt.Sprintf("/org/freedesktop/secrets/session/s%d", s.activeSessions)
			s.mu.Unlock()
			reply(req, "vo", Variant{Sig: "s", Val: ""}, path)
		case SessionIface + ".Close":
			s.mu.Lock()
			s.sessionsClosed++
			s.mu.Unlock()
			reply(req, "")
		case ServiceIface + ".Unlock":
			targets := asStrings(req.Body[0])
			s.mu.Lock()
			s.unlockedTargets = append(s.unlockedTargets, targets...)
			needPrompt := s.requireUnlock
			dismiss := s.dismissUnlock
			failEmpty := s.failUnlockEmpty
			for _, tgt := range targets {
				if s.failUnlockTarget[tgt] {
					failEmpty = true
				}
			}
			if !failEmpty && !dismiss {
				for _, tgt := range targets {
					delete(s.searchLockedCols, tgt)
				}
			}
			if needPrompt {
				s.requireUnlock = false
				s.unlockPromptCnt++
			}
			s.mu.Unlock()
			if failEmpty {
				reply(req, "aoo", []string{}, NoPromptPath)
			} else if needPrompt {
				pendingPromptResult = Variant{Sig: "ao", Val: targets}
				pendingPromptDismiss = dismiss
				reply(req, "aoo", []string{}, "/org/freedesktop/secrets/prompt/p1")
			} else {
				reply(req, "aoo", targets, NoPromptPath)
			}
		case PromptIface + ".Prompt":
			reply(req, "")
			promptPath := req.Path
			dismissed := pendingPromptDismiss
			resVal := pendingPromptResult
			s.mu.Lock()
			spoof := s.spoofPrompt
			owner := s.ownerUniqueName
			s.mu.Unlock()
			go func() {
				if spoof {
					writeMsg(&Message{
						Type:      MsgSignal,
						Sender:    ":1.666",
						Path:      promptPath,
						Interface: PromptIface,
						Member:    "Completed",
						Sig:       "bv",
						Body:      []any{true, Variant{Sig: "s", Val: ""}},
					})
				}
				writeMsg(&Message{
					Type:      MsgSignal,
					Sender:    owner,
					Path:      promptPath,
					Interface: PromptIface,
					Member:    "Completed",
					Sig:       "bv",
					Body:      []any{dismissed, resVal},
				})
			}()
		case CollectionIface + ".SearchItems":
			attrs := decodeStringMap(req.Body[0])
			var found []string
			prefix := req.Path + "/"
			s.mu.Lock()
			locked := s.searchLockedCols[req.Path]
			if !locked {
				for _, it := range s.items {
					if strings.HasPrefix(it.path, prefix) && it.service == attrs["service"] && it.account == attrs["username"] {
						found = append(found, it.path)
					}
				}
			}
			s.mu.Unlock()
			if locked {
				replyErr(req, "org.freedesktop.Secret.Error.IsLocked", "collection locked")
				continue
			}
			reply(req, "ao", found)
		case CollectionIface + ".CreateItem":
			props := decodeVariantMap(req.Body[0])
			attrs := decodeStringMap(props[ItemIface+".Attributes"].Val)
			secretFields := req.Body[1].([]any)
			val := append([]byte(nil), secretFields[2].([]byte)...)
			ct := secretFields[3].(string)
			prefix := req.Path + "/"

			s.mu.Lock()
			s.lastContentType = ct
			needPrompt := s.requireCreate
			dismiss := s.dismissCreate
			if needPrompt {
				s.requireCreate = false
			}
			var itemPath string
			if !dismiss {
				for _, it := range s.items {
					if !it.extraAttr && strings.HasPrefix(it.path, prefix) && it.service == attrs["service"] && it.account == attrs["username"] {
						it.value = val
						it.contentType = ct
						itemPath = it.path
						break
					}
				}
				if itemPath == "" {
					s.nextItem++
					itemPath = fmt.Sprintf("%s/%d", req.Path, s.nextItem)
					s.items[itemPath] = &fakeItem{
						path:        itemPath,
						service:     attrs["service"],
						account:     attrs["username"],
						value:       val,
						contentType: ct,
					}
				}
			} else {
				itemPath = NoPromptPath
			}
			s.mu.Unlock()

			if needPrompt {
				pendingPromptResult = Variant{Sig: "o", Val: itemPath}
				pendingPromptDismiss = dismiss
				reply(req, "oo", NoPromptPath, "/org/freedesktop/secrets/prompt/pcreate")
			} else {
				reply(req, "oo", itemPath, NoPromptPath)
			}
		case ItemIface + ".GetSecret":
			session := req.Body[0].(string)
			s.mu.Lock()
			it, ok := s.items[req.Path]
			s.mu.Unlock()
			if !ok {
				replyErr(req, "org.freedesktop.Secret.Error.NoSuchObject", "no such item")
				continue
			}
			reply(req, "(oayays)", []any{session, []byte{}, it.value, it.contentType})
		case ItemIface + ".Delete":
			s.mu.Lock()
			_, ok := s.items[req.Path]
			delete(s.items, req.Path)
			s.mu.Unlock()
			if !ok {
				replyErr(req, "org.freedesktop.Secret.Error.NoSuchObject", "no such item")
				continue
			}
			reply(req, "o", NoPromptPath)
		default:
			replyErr(req, "org.freedesktop.DBus.Error.UnknownMethod", req.Interface+"."+req.Member)
		}
	}
}

func decodeStringMap(v any) map[string]string {
	out := map[string]string{}
	for _, entry := range v.([]any) {
		de := entry.(DictEntry)
		out[de.Key.(string)] = de.Val.(string)
	}
	return out
}

func decodeVariantMap(v any) map[string]Variant {
	out := map[string]Variant{}
	for _, entry := range v.([]any) {
		de := entry.(DictEntry)
		out[de.Key.(string)] = de.Val.(Variant)
	}
	return out
}

func testCtx(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func TestClientProbe(t *testing.T) {
	t.Run("owned", func(t *testing.T) {
		ctx := testCtx(t, 2*time.Second)
		srv := newFakeSecretServer()
		c, done := srv.start(t, ctx)
		defer done()
		if err := c.Probe(ctx); err != nil {
			t.Fatalf("Probe: %v", err)
		}
	})

	t.Run("activatable succeeds", func(t *testing.T) {
		ctx := testCtx(t, 2*time.Second)
		srv := newFakeSecretServer()
		srv.owned = false
		srv.activatable = []string{"org.example.Other", ServiceName}
		c, done := srv.start(t, ctx)
		defer done()
		if err := c.Probe(ctx); err != nil {
			t.Fatalf("Probe activatable: %v", err)
		}
	})

	t.Run("activatable fails on spawn", func(t *testing.T) {
		ctx := testCtx(t, 2*time.Second)
		srv := newFakeSecretServer()
		srv.owned = false
		srv.activatable = []string{ServiceName}
		srv.errorMethod["ReadAlias"] = BusError{Name: "org.freedesktop.DBus.Error.Spawn.ExecFailed", Message: "no display"}
		c, done := srv.start(t, ctx)
		defer done()
		if err := c.Probe(ctx); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Probe spawn failure = %v, want ErrUnavailable", err)
		}
	})

	t.Run("unavailable", func(t *testing.T) {
		ctx := testCtx(t, 2*time.Second)
		srv := newFakeSecretServer()
		srv.owned = false
		srv.activatable = []string{"org.example.Other"}
		c, done := srv.start(t, ctx)
		defer done()
		if err := c.Probe(ctx); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Probe unavailable = %v, want ErrUnavailable", err)
		}
	})
}

func TestClientAuthFallbackEmptyAuthzid(t *testing.T) {
	ctx := testCtx(t, 2*time.Second)
	srv := newFakeSecretServer()
	srv.rejectFirstAuth = true
	c, done := srv.start(t, ctx)
	defer done()
	if err := c.Probe(ctx); err != nil {
		t.Fatalf("Probe after empty-authzid fallback: %v", err)
	}
}

func TestClientCRUDAndCollectionResolution(t *testing.T) {
	for _, tc := range []struct {
		name         string
		defaultAlias string
		collections  []string
	}{
		{"ReadAlias default", "/org/freedesktop/secrets/collection/custom", []string{"/org/freedesktop/secrets/collection/custom"}},
		{"login collection fallback", NoPromptPath, []string{LoginCollectionPath}},
		{"first collection fallback", NoPromptPath, []string{"/org/freedesktop/secrets/collection/kdewallet"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := testCtx(t, 2*time.Second)
			srv := newFakeSecretServer()
			srv.defaultAlias = tc.defaultAlias
			srv.collections = tc.collections
			c, done := srv.start(t, ctx)
			defer done()

			if _, err := c.Get(ctx, "com.example.app", "alice"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("initial Get = %v, want ErrNotFound", err)
			}
			if err := c.Set(ctx, "com.example.app", "alice", "s3cr3t-1"); err != nil {
				t.Fatalf("Set: %v", err)
			}
			if srv.lastContentType != "text/plain; charset=utf8" {
				t.Fatalf("text content type = %q", srv.lastContentType)
			}
			got, err := c.Get(ctx, "com.example.app", "alice")
			if err != nil || got != "s3cr3t-1" {
				t.Fatalf("Get = (%q, %v), want (s3cr3t-1, nil)", got, err)
			}
			binVal := "bin-\x00-\xff-secret"
			if err := c.Set(ctx, "com.example.app", "alice", binVal); err != nil {
				t.Fatalf("Set binary: %v", err)
			}
			if srv.lastContentType != "application/octet-stream" {
				t.Fatalf("binary content type = %q, want application/octet-stream", srv.lastContentType)
			}
			got, err = c.Get(ctx, "com.example.app", "alice")
			if err != nil || got != binVal {
				t.Fatalf("Get binary = (%q, %v)", got, err)
			}
			if err := c.Delete(ctx, "com.example.app", "alice"); err != nil {
				t.Fatalf("Delete: %v", err)
			}
			if _, err := c.Get(ctx, "com.example.app", "alice"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("Get after Delete = %v, want ErrNotFound", err)
			}
			if err := c.Delete(ctx, "com.example.app", "alice"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("second Delete = %v, want ErrNotFound", err)
			}
			srv.mu.Lock()
			closed := srv.sessionsClosed
			opened := srv.activeSessions
			srv.mu.Unlock()
			if closed != opened || opened == 0 {
				t.Fatalf("sessions opened=%d closed=%d, want equal and >0", opened, closed)
			}
		})
	}
}

func TestClientMultiMatchOverwriteAndDelete(t *testing.T) {
	ctx := testCtx(t, 2*time.Second)
	srv := newFakeSecretServer()
	srv.items["/org/freedesktop/secrets/collection/login/legacy1"] = &fakeItem{
		path:        "/org/freedesktop/secrets/collection/login/legacy1",
		service:     "svc",
		account:     "acct",
		value:       []byte("stale-legacy-value"),
		contentType: "text/plain",
		extraAttr:   true,
	}
	c, done := srv.start(t, ctx)
	defer done()

	if err := c.Set(ctx, "svc", "acct", "fresh-value"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if len(srv.items) != 1 {
		t.Fatalf("expected 1 item after Set deduplication, got %d", len(srv.items))
	}
	got, err := c.Get(ctx, "svc", "acct")
	if err != nil || got != "fresh-value" {
		t.Fatalf("Get = (%q, %v), want fresh-value", got, err)
	}

	srv.items["/org/freedesktop/secrets/collection/login/legacy2"] = &fakeItem{
		path:        "/org/freedesktop/secrets/collection/login/legacy2",
		service:     "svc",
		account:     "acct",
		value:       []byte("dup"),
		contentType: "text/plain",
		extraAttr:   true,
	}
	if err := c.Delete(ctx, "svc", "acct"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := c.Get(ctx, "svc", "acct"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after multi-Delete = %v, want ErrNotFound", err)
	}
}

func TestClientPromptsAndSenderVerification(t *testing.T) {
	t.Run("unlock prompt ignores spoofed sender and accepts real owner", func(t *testing.T) {
		ctx := testCtx(t, 2*time.Second)
		srv := newFakeSecretServer()
		srv.requireUnlock = true
		srv.spoofPrompt = true
		c, done := srv.start(t, ctx)
		defer done()

		if err := c.Set(ctx, "svc", "acct", "val"); err != nil {
			t.Fatalf("Set with spoofed+real unlock prompt: %v", err)
		}
		if got, err := c.Get(ctx, "svc", "acct"); err != nil || got != "val" {
			t.Fatalf("Get = (%q, %v)", got, err)
		}
		if srv.unlockPromptCnt != 1 {
			t.Fatalf("unlockPromptCnt = %d, want 1", srv.unlockPromptCnt)
		}
	})

	t.Run("create prompt accepted with object path result", func(t *testing.T) {
		ctx := testCtx(t, 2*time.Second)
		srv := newFakeSecretServer()
		srv.requireCreate = true
		c, done := srv.start(t, ctx)
		defer done()

		if err := c.Set(ctx, "svc", "acct", "val"); err != nil {
			t.Fatalf("Set with create prompt: %v", err)
		}
		if got, err := c.Get(ctx, "svc", "acct"); err != nil || got != "val" {
			t.Fatalf("Get = (%q, %v)", got, err)
		}
	})

	t.Run("unlock prompt dismissed", func(t *testing.T) {
		ctx := testCtx(t, 2*time.Second)
		srv := newFakeSecretServer()
		srv.requireUnlock = true
		srv.dismissUnlock = true
		c, done := srv.start(t, ctx)
		defer done()

		if err := c.Set(ctx, "svc", "acct", "val"); !errors.Is(err, ErrDenied) {
			t.Fatalf("Set with dismissed unlock = %v, want ErrDenied", err)
		}
	})

	t.Run("create prompt dismissed", func(t *testing.T) {
		ctx := testCtx(t, 2*time.Second)
		srv := newFakeSecretServer()
		srv.requireCreate = true
		srv.dismissCreate = true
		c, done := srv.start(t, ctx)
		defer done()

		if err := c.Set(ctx, "svc", "acct", "val"); !errors.Is(err, ErrDenied) {
			t.Fatalf("Set with dismissed create prompt = %v, want ErrDenied", err)
		}
	})
}

func TestClientBusErrorMappings(t *testing.T) {
	t.Run("unlock empty returns ErrLocked", func(t *testing.T) {
		ctx := testCtx(t, 2*time.Second)
		srv := newFakeSecretServer()
		srv.failUnlockEmpty = true
		c, done := srv.start(t, ctx)
		defer done()
		if _, err := c.Get(ctx, "svc", "acct"); !errors.Is(err, ErrLocked) {
			t.Fatalf("Get = %v, want ErrLocked", err)
		}
	})

	t.Run("IsLocked BusError maps to ErrLocked", func(t *testing.T) {
		ctx := testCtx(t, 2*time.Second)
		srv := newFakeSecretServer()
		srv.errorMethod["CreateItem"] = BusError{Name: "org.freedesktop.Secret.Error.IsLocked", Message: "collection locked"}
		c, done := srv.start(t, ctx)
		defer done()
		if err := c.Set(ctx, "svc", "acct", "v"); !errors.Is(err, ErrLocked) {
			t.Fatalf("Set = %v, want ErrLocked", err)
		}
	})

	t.Run("NoSuchObject BusError maps to ErrNotFound", func(t *testing.T) {
		ctx := testCtx(t, 2*time.Second)
		srv := newFakeSecretServer()
		srv.items["/org/freedesktop/secrets/collection/login/1"] = &fakeItem{
			path:    "/org/freedesktop/secrets/collection/login/1",
			service: "svc",
			account: "acct",
			value:   []byte("v"),
		}
		srv.errorMethod["GetSecret"] = BusError{Name: "org.freedesktop.Secret.Error.NoSuchObject", Message: "gone"}
		c, done := srv.start(t, ctx)
		defer done()
		if _, err := c.Get(ctx, "svc", "acct"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Get = %v, want ErrNotFound", err)
		}
	})

	t.Run("bus-level NoReply and TimedOut map to ErrTimeout", func(t *testing.T) {
		for _, errName := range []string{"org.freedesktop.DBus.Error.NoReply", "org.freedesktop.DBus.Error.TimedOut"} {
			ctx := testCtx(t, 2*time.Second)
			srv := newFakeSecretServer()
			srv.errorMethod["SearchItems"] = BusError{Name: errName, Message: "timed out"}
			c, done := srv.start(t, ctx)
			if _, err := c.Get(ctx, "svc", "acct"); !errors.Is(err, ErrTimeout) {
				t.Fatalf("%s -> %v, want ErrTimeout", errName, err)
			}
			done()
		}
	})

	t.Run("handlePrompt fails closed on GetNameOwner error", func(t *testing.T) {
		ctx := testCtx(t, 2*time.Second)
		srv := newFakeSecretServer()
		srv.requireUnlock = true
		srv.errorMethod["GetNameOwner"] = BusError{Name: "org.freedesktop.DBus.Error.NameHasNoOwner", Message: "gone"}
		c, done := srv.start(t, ctx)
		defer done()
		if err := c.Set(ctx, "svc", "acct", "v"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Set with failing GetNameOwner = %v, want ErrUnavailable", err)
		}
	})
}

func TestClientEmptyKeyringZeroCollections(t *testing.T) {
	ctx := testCtx(t, 2*time.Second)
	srv := newFakeSecretServer()
	srv.defaultAlias = NoPromptPath
	srv.collections = nil
	c, done := srv.start(t, ctx)
	defer done()

	// Get and Delete on an empty keyring (0 collections) must return ErrNotFound, not ErrLocked.
	if _, err := c.Get(ctx, "svc", "acct"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get on empty keyring = %v, want ErrNotFound", err)
	}
	if err := c.Delete(ctx, "svc", "acct"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete on empty keyring = %v, want ErrNotFound", err)
	}
	// Set must create the default collection and store the secret.
	if err := c.Set(ctx, "svc", "acct", "first-secret"); err != nil {
		t.Fatalf("Set on empty keyring: %v", err)
	}
	if got, err := c.Get(ctx, "svc", "acct"); err != nil || got != "first-secret" {
		t.Fatalf("Get after CreateCollection = (%q, %v), want first-secret", got, err)
	}
}

func TestClientContextTimeoutCancelAndBackground(t *testing.T) {
	t.Run("deadline returns ErrTimeout without double teardown wait", func(t *testing.T) {
		srv := newFakeSecretServer()
		srv.hangMethod = "CreateItem"
		c, done := srv.start(t, testCtx(t, 2*time.Second))
		defer done()

		opCtx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		start := time.Now()
		if err := c.Set(opCtx, "svc", "acct", "v"); !errors.Is(err, ErrTimeout) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Set hang err = %v, want ErrTimeout+DeadlineExceeded", err)
		}
		if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
			t.Fatalf("Set took %v after 60ms deadline (teardown may have blocked)", elapsed)
		}
	})

	t.Run("caller cancellation returns context.Canceled", func(t *testing.T) {
		srv := newFakeSecretServer()
		srv.hangMethod = "SearchItems"
		c, done := srv.start(t, testCtx(t, 2*time.Second))
		defer done()

		opCtx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(25*time.Millisecond, cancel)
		if _, err := c.Get(opCtx, "svc", "acct"); !errors.Is(err, context.Canceled) {
			t.Fatalf("Get canceled err = %v, want context.Canceled", err)
		}
	})

	t.Run("background context without deadline succeeds", func(t *testing.T) {
		ctx := context.Background()
		srv := newFakeSecretServer()
		c, done := srv.start(t, ctx)
		defer done()
		if err := c.Set(ctx, "svc", "acct", "no-timeout-val"); err != nil {
			t.Fatalf("Set with Background: %v", err)
		}
		if got, err := c.Get(ctx, "svc", "acct"); err != nil || got != "no-timeout-val" {
			t.Fatalf("Get with Background = (%q, %v)", got, err)
		}
	})
}

func TestClientTwoCollectionLegacyLoginCompatibility(t *testing.T) {
	const customCol = "/org/freedesktop/secrets/collection/custom"

	newTwoColServer := func() *fakeSecretServer {
		srv := newFakeSecretServer()
		srv.defaultAlias = customCol
		srv.collections = []string{customCol, LoginCollectionPath}
		return srv
	}

	t.Run("reads legacy login item and migrates on Set", func(t *testing.T) {
		ctx := testCtx(t, 2*time.Second)
		srv := newTwoColServer()
		legacyPath := LoginCollectionPath + "/legacy1"
		srv.items[legacyPath] = &fakeItem{
			path:        legacyPath,
			service:     "svc",
			account:     "acct",
			value:       []byte("legacy-secret"),
			contentType: "text/plain",
		}
		c, done := srv.start(t, ctx)
		defer done()

		got, err := c.Get(ctx, "svc", "acct")
		if err != nil || got != "legacy-secret" {
			t.Fatalf("Get legacy = (%q, %v), want (legacy-secret, nil)", got, err)
		}

		// Set writes to primary (custom) and removes stale copy in login.
		if err := c.Set(ctx, "svc", "acct", "migrated-secret"); err != nil {
			t.Fatalf("Set: %v", err)
		}
		srv.mu.Lock()
		_, legacyStillThere := srv.items[legacyPath]
		totalItems := len(srv.items)
		var customFound bool
		for p := range srv.items {
			if strings.HasPrefix(p, customCol+"/") {
				customFound = true
			}
		}
		srv.mu.Unlock()
		if legacyStillThere {
			t.Fatal("stale legacy item in /collection/login was not removed after Set")
		}
		if !customFound || totalItems != 1 {
			t.Fatalf("expected 1 item in %s, got customFound=%v total=%d", customCol, customFound, totalItems)
		}

		got, err = c.Get(ctx, "svc", "acct")
		if err != nil || got != "migrated-secret" {
			t.Fatalf("Get after migration = (%q, %v), want (migrated-secret, nil)", got, err)
		}
	})

	t.Run("deletes legacy-only item and purges both collections when duplicated", func(t *testing.T) {
		ctx := testCtx(t, 2*time.Second)
		srv := newTwoColServer()
		srv.items[LoginCollectionPath+"/only_legacy"] = &fakeItem{
			path:        LoginCollectionPath + "/only_legacy",
			service:     "svc",
			account:     "legacy-only",
			value:       []byte("old"),
			contentType: "text/plain",
		}
		srv.items[customCol+"/new"] = &fakeItem{
			path:        customCol + "/new",
			service:     "svc",
			account:     "both",
			value:       []byte("primary-val"),
			contentType: "text/plain",
		}
		srv.items[LoginCollectionPath+"/old"] = &fakeItem{
			path:        LoginCollectionPath + "/old",
			service:     "svc",
			account:     "both",
			value:       []byte("legacy-val"),
			contentType: "text/plain",
		}
		c, done := srv.start(t, ctx)
		defer done()

		// When present in both, primary (default alias) takes precedence.
		got, err := c.Get(ctx, "svc", "both")
		if err != nil || got != "primary-val" {
			t.Fatalf("Get duplicated = (%q, %v), want (primary-val, nil)", got, err)
		}

		// Delete purges legacy-only item.
		if err := c.Delete(ctx, "svc", "legacy-only"); err != nil {
			t.Fatalf("Delete legacy-only: %v", err)
		}
		if _, err := c.Get(ctx, "svc", "legacy-only"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Get after legacy-only Delete = %v, want ErrNotFound", err)
		}
		if err := c.Delete(ctx, "svc", "legacy-only"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("second Delete legacy-only = %v, want ErrNotFound", err)
		}

		// Delete purges BOTH copies when duplicated across collections.
		if err := c.Delete(ctx, "svc", "both"); err != nil {
			t.Fatalf("Delete duplicated: %v", err)
		}
		srv.mu.Lock()
		remaining := len(srv.items)
		srv.mu.Unlock()
		if remaining != 0 {
			t.Fatalf("expected 0 remaining items after dual-collection Delete, got %d", remaining)
		}
		if _, err := c.Get(ctx, "svc", "both"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Get after dual-collection Delete = %v, want ErrNotFound", err)
		}
	})

	t.Run("miss does not unlock legacy login collection unnecessarily", func(t *testing.T) {
		ctx := testCtx(t, 2*time.Second)
		srv := newTwoColServer()
		srv.failUnlockTarget[LoginCollectionPath] = true
		c, done := srv.start(t, ctx)
		defer done()

		if _, err := c.Get(ctx, "svc", "missing"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Get missing = %v, want ErrNotFound", err)
		}
		if err := c.Delete(ctx, "svc", "missing"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Delete missing = %v, want ErrNotFound", err)
		}
		srv.mu.Lock()
		unlocked := append([]string(nil), srv.unlockedTargets...)
		srv.mu.Unlock()
		for _, tgt := range unlocked {
			if tgt == LoginCollectionPath {
				t.Fatalf("legacy collection %s was unlocked on cache miss: %v", LoginCollectionPath, unlocked)
			}
		}
	})

	t.Run("locked legacy item returns ErrLocked instead of silent ErrNotFound or partial Delete", func(t *testing.T) {
		ctx := testCtx(t, 2*time.Second)
		srv := newTwoColServer()
		srv.items[LoginCollectionPath+"/locked1"] = &fakeItem{
			path:        LoginCollectionPath + "/locked1",
			service:     "svc",
			account:     "acct",
			value:       []byte("secret"),
			contentType: "text/plain",
		}
		srv.failUnlockTarget[LoginCollectionPath] = true
		c, done := srv.start(t, ctx)
		defer done()

		if _, err := c.Get(ctx, "svc", "acct"); !errors.Is(err, ErrLocked) {
			t.Fatalf("Get locked legacy = %v, want ErrLocked", err)
		}
		if err := c.Delete(ctx, "svc", "acct"); !errors.Is(err, ErrLocked) {
			t.Fatalf("Delete locked legacy = %v, want ErrLocked", err)
		}
		srv.mu.Lock()
		_, stillThere := srv.items[LoginCollectionPath+"/locked1"]
		srv.mu.Unlock()
		if !stillThere {
			t.Fatal("legacy item disappeared despite unlock failure")
		}
	})

	t.Run("SearchItems IsLocked on legacy unlocks and retries", func(t *testing.T) {
		ctx := testCtx(t, 2*time.Second)
		srv := newTwoColServer()
		srv.searchLockedCols[LoginCollectionPath] = true
		srv.items[LoginCollectionPath+"/behind_lock"] = &fakeItem{
			path:        LoginCollectionPath + "/behind_lock",
			service:     "svc",
			account:     "acct",
			value:       []byte("unlocked-ok"),
			contentType: "text/plain",
		}
		c, done := srv.start(t, ctx)
		defer done()

		got, err := c.Get(ctx, "svc", "acct")
		if err != nil || got != "unlocked-ok" {
			t.Fatalf("Get after SearchItems IsLocked unlock = (%q, %v), want (unlocked-ok, nil)", got, err)
		}
	})
}
