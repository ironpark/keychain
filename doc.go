// Package keychain stores small secrets in the operating system's own
// credential store, without cgo:
//
//   - macOS: Keychain (Security.framework generic passwords, via purego)
//   - Linux & BSDs: freedesktop.org Secret Service over the session D-Bus
//     (pure-Go wire client, no external D-Bus dependency)
//   - Windows: Credential Manager (advapi32.dll generic credentials, via
//     golang.org/x/sys/windows)
//
// Every secret is keyed by a (service, account) pair, matching the native
// data model of all three stores:
//
//   - On macOS, items are standard generic passwords (kSecClassGenericPassword)
//     storing raw UTF-8/binary bytes in kSecValueData, compatible with Keychain
//     Access and standard macOS Security.framework callers. (Note: zalando/go-keyring
//     prefixes macOS values with "go-keyring-base64:"; those encoded payloads are
//     not automatically transformed.)
//   - On Linux & BSDs, items use the attributes {"service": service, "username": account}
//     in the user's default Secret Service collection, compatible with GNOME Keyring,
//     KWallet, KeePassXC, secret-tool, and zalando/go-keyring. Note that the
//     Secret Service "plain" session transfers secrets in cleartext over the
//     user's local AF_UNIX session bus socket.
//   - On Windows, items are generic credentials (CRED_TYPE_GENERIC) with
//     TargetName "<service>:<account>" and UserName "<account>", compatible
//     with zalando/go-keyring and wincred. Because ":" joins service and
//     account, avoid ":" in service names if ambiguity with account names
//     matters.
//
// # Availability and Fallback
//
// Not every environment has an active desktop keychain — for example a
// headless Linux server, a container, an SSH session without D-Bus, or a
// browser (js/wasm). [System] probes the environment and returns an error
// wrapping [ErrUnavailable] or [ErrUnsupported] when none can be reached,
// allowing the caller to fall back cleanly (for instance to a 0600 file or
// an explicit user prompt).
//
// # Tests
//
// By default, [System] refuses to touch the user's real keychain when run
// under `go test` ([testing.Testing]), returning [ErrUnavailable]. Use
// [Memory] as an in-memory [Store] in unit tests, or pass [WithAllowInTests]
// in opt-in integration tests that intentionally exercise the OS keychain.
//
// # Limits
//
// Keychains are meant for small secrets such as API keys, OAuth tokens, or
// encryption keys. Windows Credential Manager caps generic credential blobs
// at 2560 bytes ([MaxWindowsSecretBytes]) and UserName at 513 UTF-16 code
// units; portable callers should keep values within those limits. Service
// and account strings must be valid UTF-8 without NUL bytes.
package keychain
