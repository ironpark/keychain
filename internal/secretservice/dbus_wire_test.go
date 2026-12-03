package secretservice

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
)

func TestMessageMarshalRoundTrip(t *testing.T) {
	props := []any{
		DictEntry{Key: ItemIface + ".Label", Val: Variant{Sig: "s", Val: "Password for 'alice' on 'svc'"}},
		DictEntry{Key: ItemIface + ".Attributes", Val: Variant{Sig: "a{ss}", Val: []any{
			DictEntry{Key: "service", Val: "svc"},
			DictEntry{Key: "username", Val: "alice"},
		}}},
	}
	secret := []any{"/org/freedesktop/secrets/session/s1", []byte{}, []byte("top-secret-\x00-bytes"), "text/plain; charset=utf8"}

	orig := &Message{
		Type:      MsgCall,
		Dest:      ServiceName,
		Path:      LoginCollectionPath,
		Interface: CollectionIface,
		Member:    "CreateItem",
		Sig:       "a{sv}(oayays)b",
		Body:      []any{props, secret, true},
	}

	wire, err := orig.Marshal(42)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got, err := ReadMessage(bytes.NewReader(wire))
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	if got.Serial != 42 || got.Type != MsgCall || got.Dest != orig.Dest || got.Path != orig.Path || got.Interface != orig.Interface || got.Member != orig.Member || got.Sig != orig.Sig {
		t.Fatalf("header mismatch: got %+v", got)
	}
	if !reflect.DeepEqual(got.Body, orig.Body) {
		t.Fatalf("body mismatch:\n got: %#v\nwant: %#v", got.Body, orig.Body)
	}
}

func TestEmptyAlignedArrayWithTrailingField(t *testing.T) {
	// Empty array of 8-byte aligned dict entries followed by a string:
	// encoder must pad to 8 after length=0, and decoder must consume the
	// same padding before reading the trailing string.
	orig := &Message{
		Type:      MsgCall,
		Dest:      ServiceName,
		Path:      ServicePath,
		Interface: ServiceIface,
		Member:    "Test",
		Sig:       "a{ss}s",
		Body:      []any{[]any{}, "trailing"},
	}
	wire, err := orig.Marshal(1)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got, err := ReadMessage(bytes.NewReader(wire))
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	if len(got.Body) != 2 || len(got.Body[0].([]any)) != 0 || got.Body[1] != "trailing" {
		t.Fatalf("unexpected decoded body: %#v", got.Body)
	}
}

func TestDecoderInt64AndDoubleAndBoolean(t *testing.T) {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, int64(-42))
	_ = binary.Write(&buf, binary.LittleEndian, uint64(12345678901234))
	_ = binary.Write(&buf, binary.LittleEndian, math.Float64bits(3.5))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(1))

	d := decoder{b: buf.Bytes(), order: binary.LittleEndian}
	x, err := d.value("x", 0)
	if err != nil || x != int64(-42) {
		t.Fatalf("int64 = (%#v, %v)", x, err)
	}
	u, err := d.value("t", 0)
	if err != nil || u != uint64(12345678901234) {
		t.Fatalf("uint64 = (%#v, %v)", u, err)
	}
	f, err := d.value("d", 0)
	if err != nil || f != float64(3.5) {
		t.Fatalf("float64 = (%#v, %v)", f, err)
	}
	b, err := d.value("b", 0)
	if err != nil || b != true {
		t.Fatalf("bool = (%#v, %v)", b, err)
	}

	// Boolean value > 1 must be rejected.
	badBool := make([]byte, 4)
	binary.LittleEndian.PutUint32(badBool, 2)
	bd := decoder{b: badBool, order: binary.LittleEndian}
	if _, err := bd.value("b", 0); err == nil {
		t.Fatal("expected error for boolean value 2")
	}
}

func TestReadMessageBigEndian(t *testing.T) {
	var hdr bytes.Buffer
	hdr.Write([]byte{'B', MsgReturn, 0, 1})
	body := []byte{0, 0, 0, 2, 'o', 'k', 0}
	_ = binary.Write(&hdr, binary.BigEndian, uint32(len(body)))
	_ = binary.Write(&hdr, binary.BigEndian, uint32(7))

	var fields bytes.Buffer
	fields.Write([]byte{fieldReplySerial, 1, 'u', 0})
	_ = binary.Write(&fields, binary.BigEndian, uint32(3))
	fields.Write([]byte{fieldSignature, 1, 'g', 0, 1, 's', 0})

	_ = binary.Write(&hdr, binary.BigEndian, uint32(fields.Len()))
	hdr.Write(fields.Bytes())
	for hdr.Len()%8 != 0 {
		hdr.WriteByte(0)
	}
	hdr.Write(body)

	m, err := ReadMessage(bytes.NewReader(hdr.Bytes()))
	if err != nil {
		t.Fatalf("ReadMessage big-endian: %v", err)
	}
	if m.ReplySerial != 3 || m.Sig != "s" || len(m.Body) != 1 || m.Body[0] != "ok" {
		t.Fatalf("unexpected decoded message: %+v", m)
	}
}

func TestSignatureAndValueValidation(t *testing.T) {
	badSigs := []string{
		"{ss}",                   // dict entry outside array
		"a{vs}",                  // non-basic dict key (variant)
		"a{(ss)s}",               // non-basic dict key (struct)
		"()",                     // empty struct
		strings.Repeat("y", 256), // > 255 bytes
	}
	for _, sig := range badSigs {
		if _, err := splitSig(sig); err == nil {
			t.Errorf("splitSig(%q) succeeded, want error", sig)
		}
	}

	// Encoder rejects invalid UTF-8 string, bad object path, oversized byte array.
	var e encoder
	if err := e.value("s", string([]byte{0xff, 0xfe}), 0); err == nil {
		t.Error("encoder accepted invalid UTF-8 string")
	}
	if err := e.value("o", "/bad//path", 0); err == nil {
		t.Error("encoder accepted invalid object path")
	}
	if err := e.value("o", "/bad/quote'", 0); err == nil {
		t.Error("encoder accepted object path with single quote")
	}

	// Decoder rejects non-NUL terminator and invalid UTF-8 / invalid object path.
	badStr := []byte{2, 0, 0, 0, 'o', 'k', 'X'} // missing NUL terminator
	d := decoder{b: badStr, order: binary.LittleEndian}
	if _, err := d.value("s", 0); err == nil {
		t.Error("decoder accepted string missing NUL terminator")
	}
	badUTF8 := []byte{2, 0, 0, 0, 0xff, 0xfe, 0}
	d = decoder{b: badUTF8, order: binary.LittleEndian}
	if _, err := d.value("s", 0); err == nil {
		t.Error("decoder accepted invalid UTF-8 string")
	}
	badPath := []byte{5, 0, 0, 0, '/', 'a', '\'', 'b', '/', 0}
	d = decoder{b: badPath, order: binary.LittleEndian}
	if _, err := d.value("o", 0); err == nil {
		t.Error("decoder accepted invalid object path")
	}

	// Encoder enforces maxArray and returns ErrTooLarge.
	big := make([]byte, maxArray+1)
	if err := e.value("ay", big, 0); !errors.Is(err, ErrTooLarge) {
		t.Errorf("oversized byte array err = %v, want ErrTooLarge", err)
	}
}

func TestValidObjectPath(t *testing.T) {
	good := []string{"/", "/a", "/org/freedesktop/secrets/prompt/p_1"}
	for _, p := range good {
		if !ValidObjectPath(p) {
			t.Errorf("ValidObjectPath(%q) = false, want true", p)
		}
	}
	bad := []string{"", "a/b", "/a/", "/a//b", "/a-b", "/a'b", "/a b"}
	for _, p := range bad {
		if ValidObjectPath(p) {
			t.Errorf("ValidObjectPath(%q) = true, want false", p)
		}
	}
}

func TestReadMessageRejectsMalformed(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"bad endianness", make([]byte, 16)},
		{"huge fields", []byte{'l', 1, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0x7f}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ReadMessage(bytes.NewReader(tc.data)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestSessionBusPaths(t *testing.T) {
	existing := map[string]bool{
		"/run/user/1000/bus": true,
		"/tmp/xdg-run/bus":   true,
		"/tmp/my bus/sock":   true,
		"/custom/second":     true,
	}
	exists := func(p string) bool { return existing[p] }

	t.Run("uid runtime fallback when all env vars are unset", func(t *testing.T) {
		emptyEnv := func(string) string { return "" }
		got := SessionBusPaths(emptyEnv, exists, 1000, true)
		if !reflect.DeepEqual(got, []string{"/run/user/1000/bus"}) {
			t.Fatalf("got %v, want [/run/user/1000/bus]", got)
		}
		if gotNone := SessionBusPaths(emptyEnv, exists, 9999, true); len(gotNone) != 0 {
			t.Fatalf("missing uid socket got %v, want empty", gotNone)
		}
		if gotNeg := SessionBusPaths(emptyEnv, exists, -1, true); len(gotNeg) != 0 {
			t.Fatalf("negative uid got %v, want empty", gotNeg)
		}
	})

	t.Run("XDG_RUNTIME_DIR preferred over uid fallback and deduplicated when identical", func(t *testing.T) {
		env := map[string]string{"XDG_RUNTIME_DIR": "/run/user/1000"}
		got := SessionBusPaths(func(k string) string { return env[k] }, exists, 1000, true)
		if !reflect.DeepEqual(got, []string{"/run/user/1000/bus"}) {
			t.Fatalf("dedup got %v", got)
		}

		env["XDG_RUNTIME_DIR"] = "/tmp/xdg-run"
		got = SessionBusPaths(func(k string) string { return env[k] }, exists, 1000, true)
		want := []string{"/tmp/xdg-run/bus", "/run/user/1000/bus"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("xdg+uid got %v, want %v", got, want)
		}
	})

	t.Run("unix:runtime=yes and autolaunch fallback", func(t *testing.T) {
		env := map[string]string{
			"XDG_RUNTIME_DIR":          "/run/user/1000",
			"DBUS_SESSION_BUS_ADDRESS": "unix:runtime=yes",
		}
		got := SessionBusPaths(func(k string) string { return env[k] }, exists, 1000, true)
		if !reflect.DeepEqual(got, []string{"/run/user/1000/bus"}) {
			t.Fatalf("unix:runtime=yes got %v", got)
		}

		env["DBUS_SESSION_BUS_ADDRESS"] = "autolaunch:"
		got = SessionBusPaths(func(k string) string { return env[k] }, exists, 1000, true)
		if !reflect.DeepEqual(got, []string{"/run/user/1000/bus"}) {
			t.Fatalf("autolaunch got %v", got)
		}

		// unix:runtime=yes with no XDG_RUNTIME_DIR still falls back to /run/user/<uid>/bus.
		got = SessionBusPaths(func(k string) string {
			if k == "DBUS_SESSION_BUS_ADDRESS" {
				return "unix:runtime=yes"
			}
			return ""
		}, exists, 1000, true)
		if !reflect.DeepEqual(got, []string{"/run/user/1000/bus"}) {
			t.Fatalf("unix:runtime=yes without XDG_RUNTIME_DIR got %v", got)
		}
	})

	t.Run("semicolon fallback skips missing sockets, appends runtime bus, and respects allowAbstract", func(t *testing.T) {
		env := map[string]string{
			"XDG_RUNTIME_DIR":          "/run/user/1000",
			"DBUS_SESSION_BUS_ADDRESS": "unix:path=/does/not/exist;unix:abstract=/tmp/dbus-abs;unix:path=/tmp/my%20bus/sock;unix:path=/custom/second",
		}
		gotLinux := SessionBusPaths(func(k string) string { return env[k] }, exists, 1000, true)
		wantLinux := []string{"@/tmp/dbus-abs", "/tmp/my bus/sock", "/custom/second", "/run/user/1000/bus"}
		if !reflect.DeepEqual(gotLinux, wantLinux) {
			t.Fatalf("linux got %v, want %v", gotLinux, wantLinux)
		}
		gotBSD := SessionBusPaths(func(k string) string { return env[k] }, exists, 1000, false)
		wantBSD := []string{"/tmp/my bus/sock", "/custom/second", "/run/user/1000/bus"}
		if !reflect.DeepEqual(gotBSD, wantBSD) {
			t.Fatalf("bsd got %v, want %v", gotBSD, wantBSD)
		}
	})
}
