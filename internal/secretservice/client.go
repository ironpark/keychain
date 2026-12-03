package secretservice

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	dbusService   = "org.freedesktop.DBus"
	dbusPath      = "/org/freedesktop/DBus"
	dbusInterface = "org.freedesktop.DBus"
	propsIface    = "org.freedesktop.DBus.Properties"

	ServiceName     = "org.freedesktop.secrets"
	ServicePath     = "/org/freedesktop/secrets"
	ServiceIface    = "org.freedesktop.Secret.Service"
	CollectionIface = "org.freedesktop.Secret.Collection"
	ItemIface       = "org.freedesktop.Secret.Item"
	SessionIface    = "org.freedesktop.Secret.Session"
	PromptIface     = "org.freedesktop.Secret.Prompt"

	LoginCollectionPath   = "/org/freedesktop/secrets/collection/login"
	DefaultCollectionPath = "/org/freedesktop/secrets/aliases/default"
	NoPromptPath          = "/"
)

// Sentinel errors returned by Client, mapped by the parent keychain package.
var (
	ErrNotFound    = errors.New("secret not found")
	ErrUnavailable = errors.New("secret service unavailable")
	ErrDenied      = errors.New("secret service prompt dismissed")
	ErrLocked      = errors.New("secret service collection or item is locked")
	ErrTimeout     = errors.New("secret service operation timed out")
	ErrTooLarge    = errors.New("secret exceeds D-Bus message size limit")
)

// Client speaks the freedesktop.org Secret Service protocol over a Conn.
type Client struct {
	conn *Conn
}

// NewClient wraps an authenticated D-Bus connection.
func NewClient(conn *Conn) *Client {
	return &Client{conn: conn}
}

// Probe verifies that org.freedesktop.secrets is running or activatable
// and answers a non-interactive ReadAlias("default") call in this session.
func (c *Client) Probe(ctx context.Context) error {
	reply, err := c.conn.Call(ctx, dbusService, dbusPath, dbusInterface, "NameHasOwner", "s", ServiceName)
	if err != nil {
		return mapBusErr(err)
	}
	owned := len(reply.Body) > 0 && asBool(reply.Body[0])
	if !owned {
		reply, err = c.conn.Call(ctx, dbusService, dbusPath, dbusInterface, "ListActivatableNames", "")
		if err != nil {
			return mapBusErr(err)
		}
		if len(reply.Body) == 0 || !slices.Contains(asStrings(reply.Body[0]), ServiceName) {
			return fmt.Errorf("%w: %s is not running or activatable in this session", ErrUnavailable, ServiceName)
		}
	}
	// Verify the service actually activates and responds (catches headless
	// sessions where gnome-keyring is installed/activatable but fails to start).
	if _, err := c.conn.Call(ctx, ServiceName, ServicePath, ServiceIface, "ReadAlias", "s", "default"); err != nil {
		return mapBusErr(err)
	}
	return nil
}

// Get reads the secret stored under (service, account).
// If the "default" alias points to a collection other than /collection/login
// while /collection/login also exists, Get checks the default collection first
// and falls back to /collection/login for secrets written by legacy clients
// (such as zalando/go-keyring).
func (c *Client) Get(ctx context.Context, service, account string) (string, error) {
	primary, legacy, err := c.resolveCollections(ctx)
	if err != nil {
		return "", err
	}
	if err := c.unlock(ctx, primary); err != nil {
		return "", err
	}
	items, err := c.searchItems(ctx, primary, service, account)
	if err != nil {
		return "", err
	}
	if len(items) == 0 && legacy != "" {
		legacyItems, unlocked, lerr := c.searchLegacy(ctx, legacy, service, account)
		if lerr != nil {
			return "", lerr
		}
		if len(legacyItems) > 0 {
			if !unlocked {
				if err := c.unlock(ctx, legacy); err != nil {
					return "", err
				}
			}
			items = legacyItems
		}
	}
	if len(items) == 0 {
		return "", ErrNotFound
	}
	item := items[0]
	if err := c.unlock(ctx, item); err != nil {
		return "", err
	}
	session, err := c.openSession(ctx)
	if err != nil {
		return "", err
	}
	defer c.closeSession(ctx, session)

	reply, err := c.conn.Call(ctx, ServiceName, item, ItemIface, "GetSecret", "o", session)
	if err != nil {
		return "", mapBusErr(err)
	}
	if len(reply.Body) == 0 {
		return "", errors.New("secret service: GetSecret returned empty reply")
	}
	fields, ok := reply.Body[0].([]any)
	if !ok || len(fields) < 4 {
		return "", fmt.Errorf("secret service: unexpected GetSecret payload %T", reply.Body[0])
	}
	raw, ok := fields[2].([]byte)
	if !ok {
		return "", fmt.Errorf("secret service: unexpected secret value type %T", fields[2])
	}
	return string(raw), nil
}

// Set creates or replaces the secret stored under (service, account) in the
// default collection. If no collection exists yet in the Secret Service, Set
// creates the default "Login" collection with alias "default". When a separate
// legacy /collection/login also exists, any stale matching copy there is
// removed after the primary write succeeds.
func (c *Client) Set(ctx context.Context, service, account, value string) error {
	primary, legacy, err := c.resolveCollections(ctx)
	if errors.Is(err, ErrNotFound) {
		primary, err = c.createDefaultCollection(ctx)
		legacy = ""
	}
	if err != nil {
		return err
	}
	if err := c.unlock(ctx, primary); err != nil {
		return err
	}
	session, err := c.openSession(ctx)
	if err != nil {
		return err
	}
	defer c.closeSession(ctx, session)

	attrs := []any{
		DictEntry{Key: "service", Val: service},
		DictEntry{Key: "username", Val: account},
	}
	label := fmt.Sprintf("Password for '%s' on '%s'", account, service)
	props := []any{
		DictEntry{Key: ItemIface + ".Label", Val: Variant{Sig: "s", Val: label}},
		DictEntry{Key: ItemIface + ".Attributes", Val: Variant{Sig: "a{ss}", Val: attrs}},
	}

	contentType := "text/plain; charset=utf8"
	if !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 {
		contentType = "application/octet-stream"
	}
	valBytes := []byte(value)
	defer clear(valBytes)
	secret := []any{session, []byte{}, valBytes, contentType}

	reply, err := c.conn.Call(ctx, ServiceName, primary, CollectionIface, "CreateItem", "a{sv}(oayays)b", props, secret, true)
	if err != nil {
		return mapBusErr(err)
	}
	if len(reply.Body) < 2 {
		return errors.New("secret service: CreateItem returned incomplete reply")
	}
	itemPath, _ := reply.Body[0].(string)
	prompt, _ := reply.Body[1].(string)
	if prompt != "" && prompt != NoPromptPath {
		res, err := c.handlePrompt(ctx, prompt)
		if err != nil {
			return err
		}
		if p, ok := res.Val.(string); ok && p != "" {
			itemPath = p
		}
	}
	if itemPath == "" || itemPath == NoPromptPath {
		return errors.New("secret service: CreateItem did not create an item")
	}

	// Remove any extra pre-existing matching items in primary (for instance
	// created by libsecret/secret-tool with additional attributes like
	// xdg:schema that CreateItem's exact-attribute replace=true did not overwrite).
	if matches, err := c.searchItems(ctx, primary, service, account); err == nil {
		for _, m := range matches {
			if m == itemPath {
				continue
			}
			_ = c.deleteItem(ctx, m)
		}
	}
	// If a separate legacy login collection exists, remove any stale matching
	// copy there after the primary write succeeded so the secret is cleanly
	// migrated to the default collection without leaving duplicates behind.
	if legacy != "" {
		if matches, unlocked, err := c.searchLegacy(ctx, legacy, service, account); err == nil && len(matches) > 0 {
			if unlocked || c.unlock(ctx, legacy) == nil {
				for _, m := range matches {
					if m == itemPath {
						continue
					}
					_ = c.deleteItem(ctx, m)
				}
			}
		}
	}
	return nil
}

// Delete removes every secret matching (service, account) in the default
// collection and, if a separate legacy /collection/login exists, also removes
// any matching legacy copy there.
func (c *Client) Delete(ctx context.Context, service, account string) error {
	primary, legacy, err := c.resolveCollections(ctx)
	if err != nil {
		return err
	}
	if err := c.unlock(ctx, primary); err != nil {
		return err
	}
	items, err := c.searchItems(ctx, primary, service, account)
	if err != nil {
		return err
	}
	deleted := 0
	for _, item := range items {
		if err := c.deleteItem(ctx, item); err != nil {
			if errors.Is(err, ErrNotFound) {
				continue
			}
			return err
		}
		deleted++
	}
	if legacy != "" {
		legacyItems, unlocked, err := c.searchLegacy(ctx, legacy, service, account)
		if err != nil {
			return err
		}
		if len(legacyItems) > 0 {
			if !unlocked {
				if err := c.unlock(ctx, legacy); err != nil {
					return err
				}
			}
			for _, item := range legacyItems {
				if err := c.deleteItem(ctx, item); err != nil {
					if errors.Is(err, ErrNotFound) {
						continue
					}
					return err
				}
				deleted++
			}
		}
	}
	if deleted == 0 {
		return ErrNotFound
	}
	return nil
}

func (c *Client) deleteItem(ctx context.Context, itemPath string) error {
	if err := c.unlock(ctx, itemPath); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	reply, err := c.conn.Call(ctx, ServiceName, itemPath, ItemIface, "Delete", "")
	if err != nil {
		return mapBusErr(err)
	}
	if len(reply.Body) > 0 {
		prompt, _ := reply.Body[0].(string)
		if _, err := c.handlePrompt(ctx, prompt); err != nil {
			return err
		}
	}
	return nil
}

// resolveCollections resolves the primary collection to operate on, plus an
// optional legacy collection (/org/freedesktop/secrets/collection/login) when
// "default" points to a different collection while /collection/login also
// exists (for compatibility with tools such as zalando/go-keyring that always
// prefer /collection/login):
//  1. Service.ReadAlias("default") if it resolves to a real collection path.
//  2. /org/freedesktop/secrets/collection/login if listed in Collections.
//  3. First collection listed in Collections (e.g. locked KeePassXC DB).
//  4. ErrNotFound when Collections is explicitly empty (no collections created yet).
//  5. /org/freedesktop/secrets/aliases/default fallback if Properties.Get fails.
func (c *Client) resolveCollections(ctx context.Context) (primary, legacy string, err error) {
	if reply, err := c.conn.Call(ctx, ServiceName, ServicePath, ServiceIface, "ReadAlias", "s", "default"); err == nil && len(reply.Body) > 0 {
		if p, ok := reply.Body[0].(string); ok && p != "" && p != NoPromptPath {
			if p == LoginCollectionPath || p == DefaultCollectionPath {
				return p, "", nil
			}
			cols, ok, err := c.listCollections(ctx)
			if err != nil {
				return "", "", err
			}
			if ok && slices.Contains(cols, LoginCollectionPath) {
				return p, LoginCollectionPath, nil
			}
			return p, "", nil
		}
	}
	if ctx.Err() != nil {
		return "", "", mapCtxErr(ctx.Err())
	}
	cols, ok, err := c.listCollections(ctx)
	if err != nil {
		return "", "", err
	}
	if !ok {
		return DefaultCollectionPath, "", nil
	}
	if slices.Contains(cols, LoginCollectionPath) {
		return LoginCollectionPath, "", nil
	}
	if len(cols) > 0 {
		return cols[0], "", nil
	}
	return "", "", ErrNotFound
}

func (c *Client) listCollections(ctx context.Context) ([]string, bool, error) {
	reply, err := c.conn.Call(ctx, ServiceName, ServicePath, propsIface, "Get", "ss", ServiceIface, "Collections")
	if err != nil {
		if ctx.Err() != nil {
			return nil, false, mapCtxErr(ctx.Err())
		}
		return nil, false, nil
	}
	if len(reply.Body) > 0 {
		if v, ok := reply.Body[0].(Variant); ok {
			return asStrings(v.Val), true, nil
		}
	}
	return nil, false, nil
}

// searchLegacy searches a secondary legacy collection without unlocking it
// unless SearchItems itself reports IsLocked. Missing collections are treated
// as empty.
func (c *Client) searchLegacy(ctx context.Context, col, service, account string) (items []string, unlocked bool, err error) {
	items, err = c.searchItems(ctx, col, service, account)
	if errors.Is(err, ErrLocked) {
		if uerr := c.unlock(ctx, col); uerr != nil {
			return nil, false, uerr
		}
		unlocked = true
		items, err = c.searchItems(ctx, col, service, account)
	}
	if errors.Is(err, ErrNotFound) {
		return nil, unlocked, nil
	}
	return items, unlocked, err
}

func (c *Client) createDefaultCollection(ctx context.Context) (string, error) {
	props := []any{
		DictEntry{Key: CollectionIface + ".Label", Val: Variant{Sig: "s", Val: "Login"}},
	}
	reply, err := c.conn.Call(ctx, ServiceName, ServicePath, ServiceIface, "CreateCollection", "a{sv}s", props, "default")
	if err != nil {
		return "", mapBusErr(err)
	}
	if len(reply.Body) < 2 {
		return "", errors.New("secret service: CreateCollection returned incomplete reply")
	}
	col, _ := reply.Body[0].(string)
	prompt, _ := reply.Body[1].(string)
	if prompt != "" && prompt != NoPromptPath {
		res, err := c.handlePrompt(ctx, prompt)
		if err != nil {
			return "", err
		}
		if p, ok := res.Val.(string); ok && p != "" {
			col = p
		}
	}
	if col == "" || col == NoPromptPath {
		return "", fmt.Errorf("%w: could not create default collection", ErrUnavailable)
	}
	return col, nil
}

func (c *Client) openSession(ctx context.Context) (string, error) {
	reply, err := c.conn.Call(ctx, ServiceName, ServicePath, ServiceIface, "OpenSession", "sv", "plain", Variant{Sig: "s", Val: ""})
	if err != nil {
		return "", mapBusErr(err)
	}
	if len(reply.Body) < 2 {
		return "", errors.New("secret service: OpenSession returned incomplete reply")
	}
	session, ok := reply.Body[1].(string)
	if !ok || session == "" {
		return "", errors.New("secret service: OpenSession returned empty session path")
	}
	return session, nil
}

func (c *Client) closeSession(ctx context.Context, session string) {
	if ctx.Err() != nil || c.conn.closedErr() != nil {
		return
	}
	_, _ = c.conn.Call(ctx, ServiceName, session, SessionIface, "Close", "")
}

func (c *Client) searchItems(ctx context.Context, collection, service, account string) ([]string, error) {
	attrs := []any{
		DictEntry{Key: "service", Val: service},
		DictEntry{Key: "username", Val: account},
	}
	reply, err := c.conn.Call(ctx, ServiceName, collection, CollectionIface, "SearchItems", "a{ss}", attrs)
	if err != nil {
		return nil, mapBusErr(err)
	}
	if len(reply.Body) == 0 {
		return nil, nil
	}
	return asStrings(reply.Body[0]), nil
}

func (c *Client) unlock(ctx context.Context, target string) error {
	reply, err := c.conn.Call(ctx, ServiceName, ServicePath, ServiceIface, "Unlock", "ao", []string{target})
	if err != nil {
		return mapBusErr(err)
	}
	if len(reply.Body) < 2 {
		return errors.New("secret service: Unlock returned incomplete reply")
	}
	unlocked := asStrings(reply.Body[0])
	prompt, _ := reply.Body[1].(string)
	if prompt != "" && prompt != NoPromptPath {
		res, err := c.handlePrompt(ctx, prompt)
		if err != nil {
			return err
		}
		unlocked = append(unlocked, asStrings(res.Val)...)
	}
	if len(unlocked) == 0 {
		return fmt.Errorf("%w: could not unlock %s", ErrLocked, target)
	}
	return nil
}

func (c *Client) handlePrompt(ctx context.Context, promptPath string) (Variant, error) {
	if promptPath == "" || promptPath == NoPromptPath {
		return Variant{}, nil
	}
	if !ValidObjectPath(promptPath) {
		return Variant{}, fmt.Errorf("secret service: invalid prompt path %q", promptPath)
	}

	// Resolve org.freedesktop.secrets's unique bus name (fail-closed) so
	// Prompt.Completed is strictly verified to come from the service owner.
	ownerReply, err := c.conn.Call(ctx, dbusService, dbusPath, dbusInterface, "GetNameOwner", "s", ServiceName)
	if err != nil {
		return Variant{}, mapBusErr(err)
	}
	var owner string
	if len(ownerReply.Body) > 0 {
		owner, _ = ownerReply.Body[0].(string)
	}
	if owner == "" {
		return Variant{}, fmt.Errorf("%w: %s has no bus owner", ErrUnavailable, ServiceName)
	}

	rule := fmt.Sprintf("type='signal',sender='%s',interface='%s',member='Completed',path='%s'", ServiceName, PromptIface, promptPath)
	// Subscribe locally BEFORE AddMatch and Prompt so Completed can never be missed.
	ch, cancel := c.conn.Watch(func(m *Message) bool {
		return m.Interface == PromptIface && m.Member == "Completed" && m.Path == promptPath && m.Sender == owner
	})
	defer cancel()

	if _, err := c.conn.Call(ctx, dbusService, dbusPath, dbusInterface, "AddMatch", "s", rule); err != nil {
		return Variant{}, mapBusErr(err)
	}
	defer func() {
		if ctx.Err() == nil && c.conn.closedErr() == nil {
			_, _ = c.conn.Call(ctx, dbusService, dbusPath, dbusInterface, "RemoveMatch", "s", rule)
		}
	}()

	if _, err := c.conn.Call(ctx, ServiceName, promptPath, PromptIface, "Prompt", "s", ""); err != nil {
		return Variant{}, mapBusErr(err)
	}

	select {
	case sig := <-ch:
		if len(sig.Body) < 2 {
			return Variant{}, errors.New("secret service: Prompt.Completed signal missing arguments")
		}
		dismissed, _ := sig.Body[0].(bool)
		if dismissed {
			return Variant{}, ErrDenied
		}
		res, _ := sig.Body[1].(Variant)
		return res, nil
	case <-c.conn.Done():
		if ctx.Err() != nil {
			return Variant{}, mapCtxErr(ctx.Err())
		}
		return Variant{}, c.conn.closedErr()
	case <-ctx.Done():
		return Variant{}, mapCtxErr(ctx.Err())
	}
}

func mapBusErr(err error) error {
	if err == nil {
		return nil
	}
	var be *BusError
	if !errors.As(err, &be) {
		return err
	}
	switch {
	case be.Name == "org.freedesktop.Secret.Error.IsLocked":
		return fmt.Errorf("%w: %v", ErrLocked, be)
	case be.Name == "org.freedesktop.Secret.Error.NoSuchObject":
		return fmt.Errorf("%w: %v", ErrNotFound, be)
	case be.Name == "org.freedesktop.DBus.Error.NoReply",
		be.Name == "org.freedesktop.DBus.Error.TimedOut":
		return fmt.Errorf("%w: %v", ErrTimeout, be)
	case be.Name == "org.freedesktop.DBus.Error.ServiceUnknown",
		be.Name == "org.freedesktop.DBus.Error.NameHasNoOwner",
		strings.HasPrefix(be.Name, "org.freedesktop.DBus.Error.Spawn."):
		return fmt.Errorf("%w: %v", ErrUnavailable, be)
	default:
		return err
	}
}

func asBool(v any) bool {
	b, _ := v.(bool)
	return b
}

func asStrings(v any) []string {
	switch items := v.(type) {
	case []string:
		return items
	case []any:
		out := make([]string, 0, len(items))
		for _, item := range items {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
