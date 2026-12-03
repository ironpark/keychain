# keychain

[![Go Reference](https://pkg.go.dev/badge/github.com/ironpark/keychain.svg)](https://pkg.go.dev/github.com/ironpark/keychain)

A small, zero-cgo Go package for storing secrets in the operating system's
credential store, with minimal dependencies and no external D-Bus or
keyring libraries.

```sh
go get github.com/ironpark/keychain
```

```go
ctx := context.Background()

store, err := keychain.System(ctx)
if errors.Is(err, keychain.ErrUnavailable) {
	// Headless server, container, or unsupported platform: fall back.
	log.Fatal(err)
}

app := keychain.Scope(store, "com.example.app")
if err := app.Set(ctx, "api-token", "sk-..."); err != nil {
	log.Fatal(err)
}
token, err := app.Get(ctx, "api-token")
```

## Platforms

| Platform | Backend | Implementation |
| --- | --- | --- |
| macOS | Keychain (`SecItem*` generic passwords) | `Security.framework` + `CoreFoundation` via `purego` |
| Linux & BSDs | freedesktop.org Secret Service (`org.freedesktop.secrets`) | Built-in pure-Go D-Bus wire client over session Unix socket |
| Windows | Credential Manager (generic credentials) | `advapi32.dll` (`CredReadW`/`CredWriteW`/`CredDeleteW`) via `golang.org/x/sys/windows` |
| Elsewhere (incl. `js/wasm`) | — | Returns `ErrUnavailable` wrapping `ErrUnsupported` |

### Compatibility notes

- **macOS**: Stores raw UTF-8/binary bytes in `kSecValueData` on standard
  `kSecClassGenericPassword` items (matching macOS Keychain Access and
  `Security.framework` callers; note that `zalando/go-keyring` prefixes
  macOS entries with `go-keyring-base64:`, which is not decoded automatically).
- **Linux & BSDs**: Uses `{"service": service, "username": account}` attributes
  in the user's default Secret Service collection, compatible with GNOME Keyring,
  KWallet, KeePassXC, `secret-tool`, and `zalando/go-keyring`. Uses the Secret
  Service `"plain"` session over the user's local `AF_UNIX` session bus socket.
- **Windows**: Stores `CRED_TYPE_GENERIC` credentials under TargetName
  `"<service>:<account>"` with `UserName` = `account`, compatible with
  `zalando/go-keyring` and `wincred`. Avoid `":"` in service names if
  ambiguity with account names matters.

## Design notes

- **No cgo**: Builds cleanly with `CGO_ENABLED=0` on every target.
- **Minimal dependencies**: Only `github.com/ebitengine/purego` (macOS) and
  `golang.org/x/sys` (Windows & BSD `SCM_CREDS`).
- **Context-first**: Every operation accepts `context.Context`, with a
  default 20-second per-operation timeout (`WithTimeout`). Pass
  `WithTimeout(0)` to rely solely on the caller's context.
- **Safe in tests**: `System()` refuses to touch the user's real keychain
  inside `go test` (`testing.Testing()`), returning `ErrUnavailable`. Use
  `keychain.NewMemory()` in unit tests, or pass `keychain.WithAllowInTests()`
  in opt-in integration tests (`KEYCHAIN_INTEGRATION=1 go test ./...`).
- **Uniform key validation**: Both `Memory` and all OS backends reject empty,
  NUL-containing, or non-UTF-8 `(service, account)` keys with `ErrInvalid`.
- **Sentinel errors**: `ErrNotFound`, `ErrInvalid`, `ErrTimeout`,
  `ErrUnavailable`, `ErrUnsupported`, `ErrDenied`, `ErrLocked`, `ErrTooLarge`.

## License

Apache-2.0. See [LICENSE](LICENSE).
