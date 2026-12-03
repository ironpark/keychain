// Package secretservice implements a pure-Go, zero-dependency client for
// the freedesktop.org Secret Service D-Bus API (org.freedesktop.secrets).
//
// The wire protocol, connection layer, and Secret Service RPC client have
// no OS build constraints so they can be exercised end-to-end against an
// in-memory mock server on every platform.
package secretservice

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"unicode/utf8"
)

// Variant is a D-Bus 'v' value: its type signature and payload.
type Variant struct {
	Sig string
	Val any
}

// DictEntry is a D-Bus '{kv}' element of an 'a{...}' dictionary array.
type DictEntry struct {
	Key, Val any
}

// D-Bus message types.
const (
	MsgCall   byte = 1
	MsgReturn byte = 2
	MsgError  byte = 3
	MsgSignal byte = 4
)

// D-Bus header field codes.
const (
	fieldPath        byte = 1
	fieldInterface   byte = 2
	fieldMember      byte = 3
	fieldErrorName   byte = 4
	fieldReplySerial byte = 5
	fieldDestination byte = 6
	fieldSender      byte = 7
	fieldSignature   byte = 8
)

// Wire limits mandated by the D-Bus specification.
const (
	maxSignature = 255
	maxArray     = 64 << 20
	maxMessage   = 128 << 20
	maxDepth     = 64
)

// Message is a D-Bus protocol message.
type Message struct {
	Type        byte
	Flags       byte
	Serial      uint32
	Path        string
	Interface   string
	Member      string
	ErrorName   string
	ReplySerial uint32
	Dest        string
	Sender      string
	Sig         string
	Body        []any
}

// Marshal encodes m in little-endian D-Bus wire format using serial.
func (m *Message) Marshal(serial uint32) ([]byte, error) {
	var body encoder
	types, err := splitSig(m.Sig)
	if err != nil {
		return nil, err
	}
	if len(types) != len(m.Body) {
		return nil, fmt.Errorf("dbus: %d values for signature %q", len(m.Body), m.Sig)
	}
	for i, t := range types {
		if err := body.value(t, m.Body[i], 0); err != nil {
			return nil, err
		}
	}
	if len(body.b) > maxMessage {
		return nil, fmt.Errorf("%w: dbus body size %d exceeds %d", ErrTooLarge, len(body.b), maxMessage)
	}
	var fields []any
	add := func(code byte, sig string, v any) {
		fields = append(fields, []any{code, Variant{Sig: sig, Val: v}})
	}
	if m.Path != "" {
		add(fieldPath, "o", m.Path)
	}
	if m.Interface != "" {
		add(fieldInterface, "s", m.Interface)
	}
	if m.Member != "" {
		add(fieldMember, "s", m.Member)
	}
	if m.ErrorName != "" {
		add(fieldErrorName, "s", m.ErrorName)
	}
	if m.ReplySerial != 0 {
		add(fieldReplySerial, "u", m.ReplySerial)
	}
	if m.Dest != "" {
		add(fieldDestination, "s", m.Dest)
	}
	if m.Sender != "" {
		add(fieldSender, "s", m.Sender)
	}
	if m.Sig != "" {
		add(fieldSignature, "g", m.Sig)
	}
	h := encoder{b: []byte{'l', m.Type, m.Flags, 1}}
	h.u32(uint32(len(body.b)))
	h.u32(serial)
	if err := h.value("a(yv)", fields, 0); err != nil {
		return nil, err
	}
	h.pad(8)
	if len(h.b)+len(body.b) > maxMessage {
		return nil, fmt.Errorf("%w: dbus message size %d exceeds %d", ErrTooLarge, len(h.b)+len(body.b), maxMessage)
	}
	return append(h.b, body.b...), nil
}

// ReadMessage decodes one D-Bus message from r.
func ReadMessage(r io.Reader) (*Message, error) {
	var fixed [16]byte
	if _, err := io.ReadFull(r, fixed[:]); err != nil {
		return nil, err
	}
	order, err := byteOrder(fixed[0])
	if err != nil {
		return nil, err
	}
	bodyLen := order.Uint32(fixed[4:])
	fieldsLen := order.Uint32(fixed[12:])
	buf, headerLen, err := readParts(r, fixed, bodyLen, fieldsLen)
	if err != nil {
		return nil, err
	}
	m := &Message{
		Type:   fixed[1],
		Flags:  fixed[2],
		Serial: order.Uint32(fixed[8:]),
	}
	if err := m.readHeader(buf[:headerLen], order); err != nil {
		return nil, err
	}
	padded := (headerLen + 7) &^ 7
	if err := m.readBody(buf[padded:], order); err != nil {
		return nil, err
	}
	return m, nil
}

func byteOrder(mark byte) (binary.ByteOrder, error) {
	switch mark {
	case 'l':
		return binary.LittleEndian, nil
	case 'B':
		return binary.BigEndian, nil
	default:
		return nil, fmt.Errorf("dbus: invalid endianness byte %q", mark)
	}
}

func readParts(r io.Reader, fixed [16]byte, bodyLen, fieldsLen uint32) ([]byte, int, error) {
	if fieldsLen > maxArray || bodyLen > maxMessage {
		return nil, 0, errors.New("dbus: message exceeds maximum size")
	}
	headerLen := 16 + int(fieldsLen)
	padded := (headerLen + 7) &^ 7
	if padded+int(bodyLen) > maxMessage {
		return nil, 0, errors.New("dbus: message exceeds maximum size")
	}
	buf := make([]byte, padded+int(bodyLen))
	copy(buf, fixed[:])
	if _, err := io.ReadFull(r, buf[16:]); err != nil {
		return nil, 0, err
	}
	return buf, headerLen, nil
}

func (m *Message) readHeader(buf []byte, order binary.ByteOrder) error {
	d := decoder{b: buf, pos: 12, order: order}
	fields, err := d.value("a(yv)", 0)
	if err != nil {
		return err
	}
	for _, f := range fields.([]any) {
		m.readField(f.([]any))
	}
	return nil
}

func (m *Message) readField(f []any) {
	code, v := f[0].(byte), f[1].(Variant)
	s, _ := v.Val.(string)
	switch code {
	case fieldPath:
		m.Path = s
	case fieldInterface:
		m.Interface = s
	case fieldMember:
		m.Member = s
	case fieldErrorName:
		m.ErrorName = s
	case fieldReplySerial:
		m.ReplySerial, _ = v.Val.(uint32)
	case fieldDestination:
		m.Dest = s
	case fieldSender:
		m.Sender = s
	case fieldSignature:
		m.Sig = s
	}
}

func (m *Message) readBody(buf []byte, order binary.ByteOrder) error {
	types, err := splitSig(m.Sig)
	if err != nil {
		return err
	}
	bd := decoder{b: buf, order: order}
	for _, t := range types {
		v, err := bd.value(t, 0)
		if err != nil {
			return err
		}
		m.Body = append(m.Body, v)
	}
	return nil
}

// ValidObjectPath reports whether p is a syntactically valid D-Bus object path
// per the D-Bus specification: starts with '/', elements contain only
// [A-Za-z0-9_], no empty elements ("//"), and no trailing '/' unless p == "/".
func ValidObjectPath(p string) bool {
	if p == "/" {
		return true
	}
	if len(p) == 0 || p[0] != '/' || p[len(p)-1] == '/' {
		return false
	}
	prevSlash := true
	for i := 1; i < len(p); i++ {
		c := p[i]
		if c == '/' {
			if prevSlash {
				return false
			}
			prevSlash = true
			continue
		}
		prevSlash = false
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func isBasicType(c byte) bool {
	switch c {
	case 'y', 'b', 'n', 'q', 'i', 'u', 'x', 't', 'd', 's', 'o', 'g', 'h':
		return true
	default:
		return false
	}
}

func splitSig(sig string) ([]string, error) {
	if len(sig) > maxSignature {
		return nil, fmt.Errorf("dbus: signature length %d exceeds %d", len(sig), maxSignature)
	}
	var types []string
	for sig != "" {
		t, rest, err := nextType(sig, 0)
		if err != nil {
			return nil, err
		}
		types = append(types, t)
		sig = rest
	}
	return types, nil
}

func nextType(sig string, depth int) (string, string, error) {
	if sig == "" {
		return "", "", errors.New("dbus: signature ends inside a type")
	}
	if depth > maxDepth {
		return "", "", errors.New("dbus: signature nested too deep")
	}
	switch c := sig[0]; c {
	case 'y', 'b', 'n', 'q', 'i', 'u', 'x', 't', 'd', 's', 'o', 'g', 'v', 'h':
		return sig[:1], sig[1:], nil
	case 'a':
		if len(sig) < 2 {
			return "", "", errors.New("dbus: array missing element type")
		}
		if sig[1] == '{' {
			// Dict entry '{kv}' is valid ONLY as the direct element of an array 'a{kv}',
			// and its key must be a basic (non-container) type.
			i, n, err := scanFields(sig[1:], '}', depth+1)
			if err != nil {
				return "", "", err
			}
			if n != 2 {
				return "", "", fmt.Errorf("dbus: invalid dict entry signature %q", sig)
			}
			entry := sig[1 : 1+i+1]
			if !isBasicType(entry[1]) {
				return "", "", fmt.Errorf("dbus: dict key must be a basic type in %q", sig)
			}
			return "a" + entry, sig[1+i+1:], nil
		}
		elem, rest, err := nextType(sig[1:], depth+1)
		if err != nil {
			return "", "", err
		}
		return "a" + elem, rest, nil
	case '(':
		i, n, err := scanFields(sig, ')', depth)
		if err != nil {
			return "", "", err
		}
		if n == 0 {
			return "", "", fmt.Errorf("dbus: empty struct signature %q", sig)
		}
		return sig[:i+1], sig[i+1:], nil
	default:
		// Note: bare '{' outside 'a{...}' is rejected here per the D-Bus spec.
		return "", "", fmt.Errorf("dbus: invalid signature %q", sig)
	}
}

func scanFields(sig string, end byte, depth int) (i, n int, err error) {
	i, n = 1, 0
	for {
		if i >= len(sig) {
			return 0, 0, errors.New("dbus: unterminated container in signature")
		}
		if sig[i] == end {
			break
		}
		_, rest, err := nextType(sig[i:], depth+1)
		if err != nil {
			return 0, 0, err
		}
		i = len(sig) - len(rest)
		n++
	}
	return i, n, nil
}

func alignment(t string) int {
	switch t[0] {
	case 'y', 'g', 'v':
		return 1
	case 'n', 'q':
		return 2
	case 'x', 't', 'd', '(', '{':
		return 8
	default:
		return 4
	}
}

type encoder struct{ b []byte }

func (e *encoder) pad(n int) {
	for len(e.b)%n != 0 {
		e.b = append(e.b, 0)
	}
}

func (e *encoder) u32(v uint32) {
	e.pad(4)
	e.b = binary.LittleEndian.AppendUint32(e.b, v)
}

func (e *encoder) str(s string) {
	e.u32(uint32(len(s)))
	e.b = append(e.b, s...)
	e.b = append(e.b, 0)
}

func (e *encoder) value(t string, v any, depth int) error {
	if depth > maxDepth {
		return errors.New("dbus: value nested too deep")
	}
	switch t[0] {
	case 'y', 'b', 'i', 'u':
		return e.number(t, v)
	case 's', 'o', 'g':
		return e.text(t, v)
	case 'a':
		return e.array(t, v, depth)
	case '(':
		return e.fields(t, v, depth)
	case '{':
		return e.entry(t, v, depth)
	case 'v':
		return e.variant(t, v, depth)
	default:
		return fmt.Errorf("dbus: unsupported type %s", t)
	}
}

func badValue(v any, t string) error {
	return fmt.Errorf("dbus: %T is not a valid value for type %s", v, t)
}

func (e *encoder) number(t string, v any) error {
	switch t[0] {
	case 'y':
		b, ok := v.(byte)
		if !ok {
			return badValue(v, t)
		}
		e.b = append(e.b, b)
	case 'b':
		b, ok := v.(bool)
		if !ok {
			return badValue(v, t)
		}
		var n uint32
		if b {
			n = 1
		}
		e.u32(n)
	case 'i':
		n, ok := v.(int32)
		if !ok {
			return badValue(v, t)
		}
		e.u32(uint32(n))
	case 'u':
		n, ok := v.(uint32)
		if !ok {
			return badValue(v, t)
		}
		e.u32(n)
	}
	return nil
}

func (e *encoder) text(t string, v any) error {
	s, ok := v.(string)
	if !ok {
		return badValue(v, t)
	}
	switch t[0] {
	case 's':
		if len(s) > maxMessage {
			return fmt.Errorf("%w: dbus string length %d exceeds %d", ErrTooLarge, len(s), maxMessage)
		}
		if strings.IndexByte(s, 0) >= 0 || !utf8.ValidString(s) {
			return fmt.Errorf("dbus: string contains NUL or invalid UTF-8")
		}
		e.str(s)
	case 'o':
		if !ValidObjectPath(s) {
			return fmt.Errorf("dbus: invalid object path %q", s)
		}
		e.str(s)
	case 'g':
		if len(s) > maxSignature || strings.IndexByte(s, 0) >= 0 {
			return badValue(v, t)
		}
		if _, err := splitSig(s); err != nil {
			return err
		}
		e.b = append(e.b, byte(len(s)))
		e.b = append(e.b, s...)
		e.b = append(e.b, 0)
	}
	return nil
}

func (e *encoder) array(t string, v any, depth int) error {
	elem := t[1:]
	if elem == "y" {
		if raw, ok := v.([]byte); ok {
			if len(raw) > maxArray {
				return fmt.Errorf("%w: dbus byte array size %d exceeds %d", ErrTooLarge, len(raw), maxArray)
			}
			e.u32(uint32(len(raw)))
			e.b = append(e.b, raw...)
			return nil
		}
	}
	var items []any
	switch val := v.(type) {
	case []any:
		items = val
	case []string:
		items = make([]any, len(val))
		for i, s := range val {
			items[i] = s
		}
	default:
		return badValue(v, t)
	}
	e.u32(0)
	at := len(e.b) - 4
	e.pad(alignment(elem))
	start := len(e.b)
	for _, item := range items {
		if err := e.value(elem, item, depth+1); err != nil {
			return err
		}
		if len(e.b)-start > maxArray {
			return fmt.Errorf("%w: dbus array size exceeds %d", ErrTooLarge, maxArray)
		}
	}
	binary.LittleEndian.PutUint32(e.b[at:], uint32(len(e.b)-start))
	return nil
}

func (e *encoder) fields(t string, v any, depth int) error {
	fields, ok := v.([]any)
	if !ok {
		return badValue(v, t)
	}
	types, err := splitSig(t[1 : len(t)-1])
	if err != nil {
		return err
	}
	if len(types) != len(fields) {
		return badValue(v, t)
	}
	e.pad(8)
	for i, ft := range types {
		if err := e.value(ft, fields[i], depth+1); err != nil {
			return err
		}
	}
	return nil
}

func (e *encoder) entry(t string, v any, depth int) error {
	kv, ok := v.(DictEntry)
	if !ok {
		return badValue(v, t)
	}
	types, err := splitSig(t[1 : len(t)-1])
	if err != nil {
		return err
	}
	e.pad(8)
	if err := e.value(types[0], kv.Key, depth+1); err != nil {
		return err
	}
	return e.value(types[1], kv.Val, depth+1)
}

func (e *encoder) variant(t string, v any, depth int) error {
	vv, ok := v.(Variant)
	if !ok {
		return badValue(v, t)
	}
	if _, rest, err := nextType(vv.Sig, 0); err != nil || rest != "" {
		return fmt.Errorf("dbus: invalid variant signature %q", vv.Sig)
	}
	if err := e.value("g", vv.Sig, depth+1); err != nil {
		return err
	}
	return e.value(vv.Sig, vv.Val, depth+1)
}

type decoder struct {
	b     []byte
	pos   int
	order binary.ByteOrder
}

var errShort = errors.New("dbus: message ends inside a value")

func (d *decoder) align(n int) error {
	p := (d.pos + n - 1) &^ (n - 1)
	if p > len(d.b) {
		return errShort
	}
	d.pos = p
	return nil
}

func (d *decoder) take(n int) ([]byte, error) {
	if n < 0 || len(d.b)-d.pos < n {
		return nil, errShort
	}
	b := d.b[d.pos : d.pos+n]
	d.pos += n
	return b, nil
}

func (d *decoder) u32() (uint32, error) {
	if err := d.align(4); err != nil {
		return 0, err
	}
	b, err := d.take(4)
	if err != nil {
		return 0, err
	}
	return d.order.Uint32(b), nil
}

func (d *decoder) value(t string, depth int) (any, error) {
	if depth > maxDepth {
		return nil, errors.New("dbus: value nested too deep")
	}
	switch t[0] {
	case 'y', 'b', 'i', 'u', 'h':
		return d.smallInt(t)
	case 'n', 'q':
		return d.int16(t)
	case 'x', 't', 'd':
		return d.int64(t)
	case 's', 'o', 'g':
		return d.text(t)
	case 'a':
		return d.array(t, depth)
	case '(', '{':
		return d.fields(t, depth)
	case 'v':
		return d.variant(depth)
	default:
		return nil, fmt.Errorf("dbus: unsupported type %s", t)
	}
}

func (d *decoder) smallInt(t string) (any, error) {
	switch t[0] {
	case 'y':
		b, err := d.take(1)
		if err != nil {
			return nil, err
		}
		return b[0], nil
	case 'b':
		n, err := d.u32()
		if err != nil {
			return nil, err
		}
		if n > 1 {
			return nil, fmt.Errorf("dbus: invalid boolean value %d", n)
		}
		return n == 1, nil
	case 'i':
		n, err := d.u32()
		return int32(n), err
	case 'u', 'h':
		return d.u32()
	default:
		return nil, fmt.Errorf("dbus: unsupported type %s", t)
	}
}

func (d *decoder) int16(t string) (any, error) {
	if err := d.align(2); err != nil {
		return nil, err
	}
	b, err := d.take(2)
	if err != nil {
		return nil, err
	}
	if t[0] == 'n' {
		return int16(d.order.Uint16(b)), nil
	}
	return d.order.Uint16(b), nil
}

func (d *decoder) int64(t string) (any, error) {
	if err := d.align(8); err != nil {
		return nil, err
	}
	b, err := d.take(8)
	if err != nil {
		return nil, err
	}
	u := d.order.Uint64(b)
	switch t[0] {
	case 'x':
		return int64(u), nil
	case 'd':
		return math.Float64frombits(u), nil
	default:
		return u, nil
	}
}

func (d *decoder) text(t string) (any, error) {
	switch t[0] {
	case 's', 'o':
		n, err := d.u32()
		if err != nil {
			return nil, err
		}
		if uint64(n) >= uint64(len(d.b)-d.pos) {
			return nil, errShort
		}
		b, err := d.take(int(n) + 1)
		if err != nil {
			return nil, err
		}
		if b[n] != 0 {
			return nil, errors.New("dbus: string missing NUL terminator")
		}
		s := string(b[:n])
		if strings.IndexByte(s, 0) >= 0 {
			return nil, errors.New("dbus: string contains embedded NUL")
		}
		if t[0] == 'o' {
			if !ValidObjectPath(s) {
				return nil, fmt.Errorf("dbus: invalid object path %q", s)
			}
		} else if !utf8.ValidString(s) {
			return nil, errors.New("dbus: string contains invalid UTF-8")
		}
		return s, nil
	case 'g':
		l, err := d.take(1)
		if err != nil {
			return nil, err
		}
		b, err := d.take(int(l[0]) + 1)
		if err != nil {
			return nil, err
		}
		if b[l[0]] != 0 {
			return nil, errors.New("dbus: signature missing NUL terminator")
		}
		s := string(b[:l[0]])
		if strings.IndexByte(s, 0) >= 0 {
			return nil, errors.New("dbus: signature contains embedded NUL")
		}
		return s, nil
	default:
		return nil, fmt.Errorf("dbus: unsupported type %s", t)
	}
}

func (d *decoder) array(t string, depth int) (any, error) {
	n, err := d.u32()
	if err != nil {
		return nil, err
	}
	if n > maxArray {
		return nil, errors.New("dbus: array exceeds maximum size")
	}
	elem := t[1:]
	if err := d.align(alignment(elem)); err != nil {
		return nil, err
	}
	if int(n) > len(d.b)-d.pos {
		return nil, errShort
	}
	if elem == "y" {
		raw, err := d.take(int(n))
		if err != nil {
			return nil, err
		}
		out := make([]byte, len(raw))
		copy(out, raw)
		return out, nil
	}
	end := d.pos + int(n)
	// Bound the sub-decoder to d.b[:end] so malformed elements cannot parse
	// or allocate beyond the declared array length.
	sub := decoder{b: d.b[:end], pos: d.pos, order: d.order}
	items := []any{}
	for sub.pos < end {
		v, err := sub.value(elem, depth+1)
		if err != nil {
			return nil, err
		}
		items = append(items, v)
	}
	d.pos = end
	return items, nil
}

func (d *decoder) fields(t string, depth int) (any, error) {
	if err := d.align(8); err != nil {
		return nil, err
	}
	types, err := splitSig(t[1 : len(t)-1])
	if err != nil {
		return nil, err
	}
	fields := make([]any, 0, len(types))
	for _, ft := range types {
		v, err := d.value(ft, depth+1)
		if err != nil {
			return nil, err
		}
		fields = append(fields, v)
	}
	if t[0] == '{' {
		return DictEntry{Key: fields[0], Val: fields[1]}, nil
	}
	return fields, nil
}

func (d *decoder) variant(depth int) (any, error) {
	s, err := d.value("g", depth+1)
	if err != nil {
		return nil, err
	}
	sig := s.(string)
	if _, rest, err := nextType(sig, depth+1); err != nil || rest != "" {
		return nil, fmt.Errorf("dbus: invalid variant signature %q", sig)
	}
	v, err := d.value(sig, depth+1)
	if err != nil {
		return nil, err
	}
	return Variant{Sig: sig, Val: v}, nil
}
