# macavpn

Connect to an Azure Point-to-Site VPN that uses **Microsoft Entra ID**
authentication from macOS through **Tunnelblick**, signing in with the
default browser.

## Why

The Azure VPN Client for macOS signs in through an embedded web view. Entra
does not offer passkeys (FIDO2) there, so when a tenant's Conditional Access
requires a passkey or another phishing-resistant method, sign-in loops on
"Let's keep your account secure" and never completes. This affects guest (B2B)
accounts as much as members. The Windows client is not affected.

macavpn signs in through your default browser instead, where passkeys and
Conditional Access work normally, and passes the resulting access token to
Tunnelblick.

Stock OpenVPN cannot carry that token. The Entra access token (2-3 KB) is the
OpenVPN password, and `make build` changes OpenVPN in three places:

| Change | Why |
|--------|-----|
| `USER_PASS_LEN` 128 → 8192 | password buffer (same change as [OpenP2S](https://github.com/wyruweso/openp2s)) |
| `TLS_CHANNEL_BUF_SIZE` 2048 → 16384 | control message carrying the password (same as OpenP2S) |
| new option `macavpn-token-file FILE` | same as `auth-user-pass FILE` ([patches/macavpn-token-file.c](patches/macavpn-token-file.c)) |

Tunnelblick itself cannot deliver the token: it refuses passwords longer than
251 bytes, and it copies the file named by `auth-user-pass` into the installed
configuration, which would freeze a token that expires within the hour. It
does not touch `macavpn-token-file`, so OpenVPN reads the current token from
`~/.config/macavpn/<name>.token` on every connect.

## Requirements

- macOS (Apple Silicon or Intel) with the Xcode Command Line Tools
  (`xcode-select --install`)
- [Tunnelblick](https://tunnelblick.net)
- An Azure VPN Client profile (`azurevpnconfig.xml`) for a gateway with
  Microsoft Entra ID authentication and the OpenVPN protocol over TCP. Get it
  from the Azure portal (*Point-to-site configuration > Download VPN client*,
  file `AzureVPN/azurevpnconfig.xml`) or export it from the Azure VPN Client.

## Quick start

With Homebrew (builds OpenSSL and the patched OpenVPN during install):

```sh
brew install --cask tunnelblick
brew tap fichte/macavpn
brew trust --formula fichte/macavpn/macavpn   # Homebrew 7 asks before using a third-party tap
brew install fichte/macavpn/macavpn
macavpn install                              # asks for your password (sudo)
# quit and restart Tunnelblick
macavpn import ~/Downloads/azurevpnconfig.xml
```

From a clone of this repository:

```sh
make build                                   # ~3 minutes, builds into build/
make install                                 # asks for your password (sudo)
# quit and restart Tunnelblick
make import PROFILE=~/Downloads/azurevpnconfig.xml
```

Then connect with **Connect** in the Tunnelblick menu, like any other
Tunnelblick VPN (or `macavpn connect` / `make connect` in a terminal). In a
clone, `./macavpn <command>` works like the Homebrew command; the make targets
below call it.

After `brew upgrade macavpn`, run `macavpn install` and `macavpn import` again
when the OpenVPN or OpenSSL version changed: Tunnelblick keeps using the copy
installed under `/Library`, and the import selects the new version for the
connection.

## Connecting from the Tunnelblick menu

The imported configuration contains a `pre-connect.sh`, which Tunnelblick runs
(as root) before it starts OpenVPN. It immediately switches to your user and
runs `macavpn.py ensure-token`:

- If the saved token is valid for at least two more minutes, Tunnelblick
  connects right away.
- Otherwise a browser tab opens for sign-in. When the browser still has a
  session, this usually finishes within seconds and the connection continues.
- Tunnelblick allows `pre-connect.sh` only 15 seconds. If the sign-in takes
  longer (e.g. a passkey prompt), this attempt stops with an error; finish the
  sign-in, wait for the "Signed in" notification and click **Connect** again.

The token lasts about 85 minutes. Tokens are only renewed when you connect; a
connection that is still up when the token expires is not affected until it
reconnects.

`make import` asks Tunnelblick to install the configuration (Tunnelblick asks
for your password), selects the patched OpenVPN for it, sets *Set DNS/WINS* to
*Set nameserver* and enables *Allow changes to manually-set network settings*
for the connection. The last one matters if your Mac's network service has DNS
servers set by hand (for example a local resolver): Tunnelblick then ignores
the DNS server the gateway pushes, names of Azure private endpoints
(`*.privatelink.*`, e.g. App Service or Storage) resolve to their public
addresses and the service answers 403 Forbidden. Tunnelblick restores your
DNS settings on disconnect. (*Set nameserver (OpenVPN)* does not work with a
custom OpenVPN: Tunnelblick passes its DNS script path unquoted, and the path
contains a space.) `make connect`
opens a browser tab for sign-in, saves the token and tells Tunnelblick to
connect. Disconnect with `make disconnect` or from the Tunnelblick menu.

With more than one imported connection, add `NAME=<connection>` (the `<name>`
from the profile) to `connect`, `disconnect` and `token`.

## Targets

| Target | What it does |
|--------|--------------|
| `make build` | Download (SHA-256 verified) and build static OpenSSL and the patched OpenVPN into `build/` |
| `make install` | Install the patched OpenVPN into Tunnelblick as version `<openvpn>-openssl-<openssl>` (sudo) |
| `make uninstall` | Remove every macavpn OpenVPN build from Tunnelblick (sudo) |
| `make status` | Pinned, built and installed versions, newer upstream OpenVPN/OpenSSL releases, imported connections and their Tunnelblick state (connected, disconnected, connecting) |
| `make import PROFILE=…` | Render the Tunnelblick configuration, select the patched OpenVPN, import it |
| `make connect` | Sign in with the browser if the token is not valid, then connect |
| `make token` | Sign in and renew the token now |
| `make disconnect` | Disconnect |
| `make test` | Unit tests |
| `make clean` | Delete `build/` |

## Upgrading OpenVPN or OpenSSL

`make status` reports new upstream releases. To upgrade, edit `versions.mk`:
set the new version and the SHA-256 of its release tarball, after checking the
upstream GPG signature
([OpenVPN](https://community.openvpn.net/Security%20Announcements),
[OpenSSL](https://openssl-library.org/source/)). Then:

```sh
make build uninstall install      # then restart Tunnelblick
make import PROFILE=…             # selects the new version for the connection
```

The build refuses to continue if upstream changes any of the patched lines,
so a new OpenVPN release is never built half-patched.

Nothing updates this OpenVPN automatically. Check `make status` regularly and
upgrade when a security release appears.

## Files outside the repository

| Path | Content |
|------|---------|
| `/Library/Application Support/Tunnelblick/Openvpn/openvpn-*/` | The installed patched `openvpn`, its `openvpn-down-root.so` plugin and `dns_updown_script.sh` (root-owned; Tunnelblick refuses a folder without the plugin) |
| `~/.config/macavpn/<name>.json` | Tenant and application id of an imported connection (no secrets) |
| `~/.config/macavpn/<name>.token` | `AzureAD`, then the current access token (mode 0600) |
| `~/.config/macavpn/tblk/<name>.tblk` | Rendered Tunnelblick configuration (holds the tls-auth key) |

## Security notes

- Tunnelblick runs OpenVPN as root. The build links OpenSSL statically with
  `OPENSSLDIR=/var/empty` and without loadable-module support, so the root
  process never reads a user-writable `openssl.cnf` (for example Homebrew's),
  and it refuses to produce a binary linked against non-system libraries.
- The access token in `~/.config/macavpn/<name>.token` (0600) is valid for
  about an hour; anyone who copies it during that time can connect as you.
  There is no refresh token; when it expires, run `make connect` again.
- OpenVPN runs as root and reads the token file from your home folder, like
  `auth-user-pass FILE` would. `macavpn-token-file` is accepted only in the
  configuration file, never from the server.
- `pre-connect.sh` runs as root but only calls `launchctl asuser` and
  `sudo -u <you>`; `macavpn.py` (writable by you) never runs as root. The
  script names the user and repository path at import time, so run
  `make import` again after moving the repository.
- The profile and the rendered configuration contain the gateway's shared
  tls-auth key. `.gitignore` keeps `*.xml`, `*.ovpn` and `*.tblk` out of git;
  keep profiles out of the repository anyway.
- The gateway certificate is checked against the DigiCert roots in
  `certs/azure-roots.pem` and the per-gateway name derived from the gateway
  host, as OpenP2S does.

## Limitations

- TCP profiles and Azure Public (`login.microsoftonline.com`) only.
- Nothing refreshes the token automatically. A reconnect reads the newest
  token file; once the token has expired, run `make connect` (or `make token`
  while still connected) again.
- Not affiliated with Microsoft. Use it only on VPNs you are allowed to use
  with a third-party client.

## Credits

The credential limits, the Azure OpenVPN configuration and the gateway roots
follow [OpenP2S](https://github.com/wyruweso/openp2s) and
[Luca Boccassi's OpenVPN patches](https://gerrit.openvpn.net/q/owner:luca.boccassi@gmail.com).

## License

MIT, see [LICENSE](LICENSE). The OpenVPN and OpenSSL that `make build`
downloads keep their own licenses (GPL-2.0 and Apache-2.0).
