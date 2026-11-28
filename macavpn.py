#!/usr/bin/python3 -I
"""macavpn: Azure Point-to-Site VPN with Microsoft Entra ID sign-in through Tunnelblick.

The Azure VPN Client for macOS signs in through an embedded web view, where
Entra cannot offer passkeys. macavpn signs in through the default browser
(passkeys and Conditional Access work there) and hands the access token to
Tunnelblick, which runs the patched OpenVPN built by `make build`.

  macavpn.py import --openvpn-version V PROFILE.xml   add a profile to Tunnelblick
  macavpn.py token      [NAME]                         sign in, save the token for Tunnelblick
  macavpn.py connect    [NAME]                         token if needed, then connect in Tunnelblick
  macavpn.py disconnect [NAME]                         disconnect in Tunnelblick
  macavpn.py status                                    imported connections, connected or not
  macavpn.py ensure-token NAME                         used by Tunnelblick's pre-connect.sh

NAME may be left out when exactly one connection has been imported. The
imported configuration also signs in by itself when you click Connect in
Tunnelblick (pre-connect.sh runs `ensure-token` as you).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.server
import json
import os
import pwd
import re
import secrets
import shlex
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

# Not resolved: under Homebrew the stable opt/ path survives upgrades, and
# pre-connect.sh embeds this path.
SCRIPT = Path(os.path.abspath(__file__))
HERE = SCRIPT.parent
ROOTS_PEM = HERE / "certs" / "azure-roots.pem"
STATE_DIR = Path.home() / ".config" / "macavpn"
# Rendered Tunnelblick configurations hold the gateway's tls-auth key: keep them
# in the private state folder, not in the (possibly Homebrew-owned) install folder.
TBLK_DIR = STATE_DIR / "tblk"
TUNNELBLICK_PREFS = "net.tunnelblick.tunnelblick"
TUNNELBLICK_DNS_SET_NAMESERVER = 1  # USEDNS_SET_NAMESERVER in Tunnelblick's defines.h
# Configuration `state` values (tunnelblick.sdef); any other value is progress towards a connection.
TUNNELBLICK_STATE_LABELS = {"CONNECTED": "connected", "EXITING": "disconnected"}
# Checks `is running` first so a status query never launches Tunnelblick. Two lists,
# because `repeat with c in configurations` fails in Tunnelblick (-1708).
TUNNELBLICK_STATES_SCRIPT = """\
if application "Tunnelblick" is running then
  tell application "Tunnelblick"
    set names to name of configurations
    set states to state of configurations
  end tell
  set out to "running" & linefeed
  repeat with i from 1 to count of names
    set out to out & item i of names & tab & item i of states & linefeed
  end repeat
  return out
end if
return ""
"""
# Patched OpenVPN USER_PASS_LEN (scripts/build.sh); the buffer includes the NUL.
USER_PASS_LEN = 8192
TOKEN_RE = re.compile(r"[A-Za-z0-9._-]+")
SIGNIN_TIMEOUT_S = 300
# A token with less time left is renewed before connecting.
MIN_TOKEN_LEFT_S = 120
# Tunnelblick terminates pre-connect.sh after 15 s; wait a little less for sign-in.
PRECONNECT_WAIT_S = 12
DEFAULT_PORT = 443
GUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
GATEWAY_HOST = re.compile(rf"^azuregateway-({GUID})-[0-9a-z]+\.((?:ln\.)?vpn\.azure\.com)$")
NAME_RE = re.compile(r"[A-Za-z0-9._-]+")


class MacavpnError(Exception):
    pass


# ---------------------------------------------------------------- profile ---

def _xpath(path: str) -> str:
    # Portal downloads use a default XML namespace, client exports none: match both.
    return ".//" + "/".join(f"{{*}}{part}" for part in path.split("/"))


def _text(root: ET.Element, tag: str) -> str:
    el = root.find(_xpath(tag))
    value = (el.text or "").strip() if el is not None else ""
    if not value:
        raise MacavpnError(f"profile has no <{tag}>")
    return value


def load_profile(path: str) -> dict[str, Any]:
    """Read and validate an Azure VPN Client profile using Entra ID authentication."""
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError) as e:
        raise MacavpnError(f"cannot read profile {path}: {e}") from e
    name = _text(root, "name")
    if not NAME_RE.fullmatch(name):
        raise MacavpnError("profile <name> must be letters, digits, '.', '_' or '-'")
    if _text(root, "clientauth/type").lower() != "aad":
        raise MacavpnError("profile does not use Microsoft Entra ID (aad) authentication")
    tenant = _text(root, "aad/tenant").rstrip("/").lower()
    m = re.fullmatch(rf"https://login\.microsoftonline\.com/({GUID})", tenant)
    if not m:
        raise MacavpnError("profile <tenant> is not https://login.microsoftonline.com/<tenant-id>")
    audience = _text(root, "aad/audience").lower()
    if not re.fullmatch(GUID, audience):
        raise MacavpnError("profile <audience> is not an application id (GUID)")
    secret = _text(root, "serversecret").lower()
    if not re.fullmatch(r"[0-9a-f]{512}", secret):
        raise MacavpnError("profile <serversecret> is not 512 hex characters")
    transport = root.find(_xpath("transportprotocol"))
    if transport is not None and (transport.text or "").strip().lower() not in ("", "tcp"):
        raise MacavpnError("only TCP profiles are supported")
    if any(len(r) for tag in ("includeroutes", "excluderoutes") for r in root.iterfind(_xpath(tag))):
        print("warning: profile <includeroutes>/<excluderoutes> are not applied; "
              "only routes pushed by the gateway are used", file=sys.stderr)
    gateways = [(e.text or "").strip().lower() for e in root.findall(_xpath("ServerEntry/fqdn"))]
    if not gateways or not all(gateways):
        raise MacavpnError("profile has no gateway <fqdn>")
    return {"name": name, "tenant_id": m.group(1), "audience": audience,
            "secret": secret, "gateways": gateways}


def certificate_name(gateways: list[str]) -> str:
    """Name the gateway certificate must carry (same rule as OpenP2S)."""
    names = set()
    for host in gateways:
        m = GATEWAY_HOST.fullmatch(host)
        if m:
            names.add(f"{m.group(1)}.{m.group(2)}")
        elif re.fullmatch(r"[a-z0-9-]+\.vpn\.azure\.com", host):
            names.add("*.vpn.azure.com")
        else:
            raise MacavpnError(f"cannot work out the certificate name for {host}")
    if len(names) != 1:
        raise MacavpnError("gateways disagree on the certificate name")
    return names.pop()


# ----------------------------------------------------------------- config ---

def config_value(value: str) -> str:
    # The config is read by OpenVPN running as root: a newline would append a directive.
    if not value or re.search(r"[\s\"'#;\\\x00-\x1f]", value):
        raise MacavpnError(f"unsafe value for an OpenVPN config: {value!r}")
    return value


def static_key(secret: str) -> str:
    lines = [secret[i:i + 32] for i in range(0, len(secret), 32)]
    return "\n".join(["-----BEGIN OpenVPN Static key V1-----", *lines,
                      "-----END OpenVPN Static key V1-----"])


def render_config(profile: dict[str, Any], roots_pem: str, token_file: Path) -> str:
    lines = ["client", "dev tun", "proto tcp-client"]
    lines += [f"remote {config_value(g)} {DEFAULT_PORT}" for g in profile["gateways"]]
    lines += [
        "nobind", "resolv-retry infinite",
        "remote-cert-tls server",
        f"verify-x509-name {config_value(certificate_name(profile['gateways']))} name",
        "cipher AES-256-GCM", "data-ciphers AES-256-GCM", "data-ciphers-fallback AES-256-GCM",
        "auth SHA256",
        # The Entra token cannot be renegotiated. auth-nocache makes OpenVPN read
        # the token file again on every (re)connect, so it uses the newest token.
        "reneg-sec 0", "auth-nocache",
        # Patched-OpenVPN alias of `auth-user-pass FILE` (patches/macavpn-token-file.c):
        # Tunnelblick would copy an auth-user-pass file at import and freeze the token.
        # File: "AzureAD" then the Entra access token, written by `macavpn.py token`.
        f"macavpn-token-file {config_value(str(token_file))}",
        "verb 3",
        "<ca>", roots_pem.strip(), "</ca>",
        "key-direction 1",
        "<tls-auth>", static_key(profile["secret"]), "</tls-auth>",
    ]
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ state ---

def write_private(path: Path, data: str) -> None:
    """Atomically write a 0600 file that is never briefly world-readable."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def token_path(name: str) -> Path:
    return STATE_DIR / f"{name}.token"


def save_token(name: str, token: str) -> None:
    """Write the credentials file OpenVPN reads: username AzureAD, password = token (0600)."""
    if not TOKEN_RE.fullmatch(token):
        raise MacavpnError("token contains unexpected characters; not saved")
    write_private(token_path(name), f"AzureAD\n{token}\n")


def token_seconds_left(name: str) -> int:
    """Seconds until the saved token expires (0 if missing or unreadable). Not a validity check."""
    try:
        token = token_path(name).read_text().split("\n")[1]
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        return max(0, int(claims["exp"]) - int(time.time()))
    except (OSError, IndexError, ValueError, KeyError, TypeError):
        return 0


def render_preconnect(name: str, user: str, script: Path) -> str:
    """Tunnelblick runs this as root before OpenVPN starts; the sign-in runs as `user`."""
    return "\n".join([
        "#!/bin/bash",
        "# Generated by macavpn. Root only resolves the user and hands over: the",
        "# user-writable macavpn.py is never executed with root privileges.",
        f"user={shlex.quote(user)}",
        'uid="$(/usr/bin/id -u "$user")" || exit 1',
        'exec /bin/launchctl asuser "$uid" /usr/bin/sudo -u "$user" -H \\',
        f"    /usr/bin/python3 -I {shlex.quote(str(script))} ensure-token {shlex.quote(name)}",
        "",
    ])


def notify(message: str) -> None:
    text = message.replace("\\", "\\\\").replace('"', '\\"')
    subprocess.run(["/usr/bin/osascript", "-e", f'display notification "{text}" with title "macavpn"'],
                   capture_output=True)


def save_connection(profile: dict[str, Any]) -> None:
    """Keep what sign-in needs, so later commands do not need the profile (no secrets)."""
    meta = {k: profile[k] for k in ("name", "tenant_id", "audience")}
    write_private(STATE_DIR / f"{profile['name']}.json", json.dumps(meta, indent=2) + "\n")


def imported_names() -> list[str]:
    return sorted(p.stem for p in STATE_DIR.glob("*.json"))


def load_connection(name: str | None) -> dict[str, Any]:
    if name is None:
        names = imported_names()
        if not names:
            raise MacavpnError("no connection imported yet: make import PROFILE=<azurevpnconfig.xml>")
        if len(names) > 1:
            raise MacavpnError(f"several connections imported, pick one with NAME=: {', '.join(names)}")
        name = names[0]
    if not NAME_RE.fullmatch(name):
        raise MacavpnError(f"invalid connection name: {name!r}")
    try:
        meta = json.loads((STATE_DIR / f"{name}.json").read_text())
    except FileNotFoundError as e:
        raise MacavpnError(f"connection {name!r} is not imported: make import PROFILE=...") from e
    if meta.get("name") != name or not re.fullmatch(GUID, meta.get("tenant_id", "")) \
            or not re.fullmatch(GUID, meta.get("audience", "")):
        raise MacavpnError(f"{STATE_DIR / (name + '.json')} is damaged; import the profile again")
    return meta


# ---------------------------------------------------------------- sign-in ---

class _Redirect(http.server.BaseHTTPRequestHandler):
    result: dict[str, list[str]] | None = None  # set on the class by sign_in()

    def do_GET(self) -> None:
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        if "code" not in query and "error" not in query:
            self.send_error(404)
            return
        type(self).result = query
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"Sign-in finished. You can close this tab.\n")

    def log_message(self, *args: Any) -> None:  # keep the authorization code out of the terminal
        pass


def sign_in(conn: dict[str, Any]) -> tuple[str, Any]:
    """Authorization code + PKCE in the default browser; returns (access token, expires_in)."""
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(24)
    scope = f"{conn['audience']}/.default"
    base = f"https://login.microsoftonline.com/{conn['tenant_id']}/oauth2/v2.0"

    _Redirect.result = None
    server = http.server.HTTPServer(("127.0.0.1", 0), _Redirect)
    server.timeout = 1
    redirect = f"http://localhost:{server.server_port}"
    url = f"{base}/authorize?" + urllib.parse.urlencode({
        "client_id": conn["audience"], "response_type": "code", "redirect_uri": redirect,
        "scope": scope, "state": state, "code_challenge": challenge,
        "code_challenge_method": "S256"})
    expired = threading.Event()
    timer = threading.Timer(SIGNIN_TIMEOUT_S, expired.set)
    timer.start()
    try:
        subprocess.run(["/usr/bin/open", url], check=True)
        print("Sign in in the browser tab that just opened...", file=sys.stderr)
        while _Redirect.result is None and not expired.is_set():
            server.handle_request()
    finally:
        timer.cancel()
        server.server_close()
    result = _Redirect.result
    if result is None:
        raise MacavpnError(f"no sign-in within {SIGNIN_TIMEOUT_S} s")
    if result.get("state", [""])[0] != state:
        raise MacavpnError("sign-in reply had the wrong state; ignored")
    if "error" in result:
        raise MacavpnError(f"sign-in failed: {result.get('error_description', result['error'])[0]}")

    body = urllib.parse.urlencode({
        "client_id": conn["audience"], "grant_type": "authorization_code", "scope": scope,
        "code": result["code"][0], "redirect_uri": redirect, "code_verifier": verifier}).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(f"{base}/token", data=body), timeout=30) as r:
            tokens = json.load(r)
    except urllib.error.HTTPError as e:
        detail = json.loads(e.read() or b"{}").get("error_description", str(e))
        raise MacavpnError(f"token request failed: {detail}") from e
    token = tokens.get("access_token", "")
    if not token:
        raise MacavpnError("token response had no access_token")
    if len(token) >= USER_PASS_LEN:
        raise MacavpnError(f"token is {len(token)} bytes; the patched OpenVPN takes < {USER_PASS_LEN}")
    return token, tokens.get("expires_in")


# --------------------------------------------------------------- commands ---

def tunnelblick(verb: str, name: str) -> None:
    script = f'tell application "Tunnelblick" to {verb} "{name}"'
    out = subprocess.run(["/usr/bin/osascript", "-e", script], capture_output=True, text=True)
    if out.returncode != 0 or out.stdout.strip() != "true":
        detail = out.stderr.strip() or out.stdout.strip() or "returned false"
        raise MacavpnError(f"Tunnelblick could not {verb} {name!r}: {detail} (is it imported?)")


def tunnelblick_states() -> dict[str, str]:
    """Tunnelblick's `state` of each configuration, by configuration name."""
    out = subprocess.run(["/usr/bin/osascript", "-e", TUNNELBLICK_STATES_SCRIPT],
                         capture_output=True, text=True)
    if out.returncode != 0:
        raise MacavpnError(f"cannot read Tunnelblick state: {out.stderr.strip() or 'osascript failed'}")
    lines = out.stdout.splitlines()
    if not lines or lines[0] != "running":
        raise MacavpnError("Tunnelblick is not running")
    return dict(line.split("\t", 1) for line in lines[1:] if "\t" in line)


def cmd_import(profile_path: str, openvpn_version: str) -> None:
    profile = load_profile(profile_path)
    name = profile["name"]
    tblk = TBLK_DIR / f"{name}.tblk"
    resources = tblk / "Contents" / "Resources"
    write_private(resources / "config.ovpn", render_config(profile, ROOTS_PEM.read_text(), token_path(name)))
    # Lets Tunnelblick's Connect button sign in by itself (see ensure-token).
    preconnect = resources / "pre-connect.sh"
    write_private(preconnect, render_preconnect(name, pwd.getpwuid(os.getuid()).pw_name, SCRIPT))
    preconnect.chmod(0o700)
    save_connection(profile)
    # Tunnelblick must use the patched build; any other OpenVPN truncates the token.
    subprocess.run(["/usr/bin/defaults", "write", TUNNELBLICK_PREFS,
                    f"{name}-openvpnVersion", "-string", openvpn_version], check=True)
    # DNS: Tunnelblick's "Set nameserver" ignores the DNS server the gateway pushes
    # when the Mac's network service has manually set DNS servers, and Azure
    # private endpoints (privatelink) then resolve to public addresses (403).
    # "Set nameserver (OpenVPN)" cannot be used: Tunnelblick passes the path of a
    # custom OpenVPN's DNS script unquoted, and it contains a space.
    for key, kind, value in ((f"{name}useDNS", "-int", str(TUNNELBLICK_DNS_SET_NAMESERVER)),
                             (f"{name}-allowChangesToManuallySetNetworkSettings", "-bool", "true")):
        subprocess.run(["/usr/bin/defaults", "write", TUNNELBLICK_PREFS, key, kind, value], check=True)
    subprocess.run(["/usr/bin/open", "-a", "Tunnelblick", str(tblk)], check=True)
    print(f"Tunnelblick is importing {name!r} (it asks for your password).\n"
          "Then click Connect in the Tunnelblick menu.")


def cmd_token(name: str | None, force: bool = True, notify_user: bool = False) -> dict[str, Any]:
    conn = load_connection(name)
    if not force and token_seconds_left(conn["name"]) >= MIN_TOKEN_LEFT_S:
        print(f"token for {conn['name']!r} still valid for {token_seconds_left(conn['name'])} s")
        return conn
    try:
        token, expires_in = sign_in(conn)
        save_token(conn["name"], token)
    except MacavpnError as e:
        if notify_user:
            notify(f"Sign-in for {conn['name']} failed: {e}")
        raise
    finally:
        if notify_user:
            (STATE_DIR / f"{conn['name']}.signin").unlink(missing_ok=True)
    if notify_user:
        notify(f"Signed in for {conn['name']}. If Tunnelblick is not connecting, click Connect again.")
    print(f"token for {conn['name']!r} saved (valid ~{expires_in} s)")
    return conn


def start_background_signin(name: str) -> None:
    """Start one browser sign-in that outlives pre-connect.sh (Tunnelblick kills it after 15 s)."""
    lock = STATE_DIR / f"{name}.signin"
    try:
        os.kill(int(lock.read_text()), 0)
        return  # a sign-in for this connection is already open
    except (OSError, ValueError):
        pass
    proc = subprocess.Popen([sys.executable, "-I", str(SCRIPT), "token", "--notify", name],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True)
    write_private(lock, f"{proc.pid}\n")


def cmd_ensure_token(name: str) -> None:
    """Called from pre-connect.sh: succeed only once a token valid long enough is saved."""
    conn = load_connection(name)
    if token_seconds_left(conn["name"]) >= MIN_TOKEN_LEFT_S:
        print(f"token for {conn['name']!r} valid for {token_seconds_left(conn['name'])} s")
        return
    start_background_signin(conn["name"])
    deadline = time.monotonic() + PRECONNECT_WAIT_S
    while time.monotonic() < deadline:
        time.sleep(0.5)
        if token_seconds_left(conn["name"]) >= MIN_TOKEN_LEFT_S:
            print(f"signed in for {conn['name']!r}")
            return
    raise MacavpnError("sign-in is still open in the browser; click Connect again once it is done")


def cmd_connect(name: str | None) -> None:
    conn = cmd_token(name, force=False)
    tunnelblick("connect", conn["name"])
    print(f"Tunnelblick is connecting {conn['name']!r}")


def cmd_disconnect(name: str | None) -> None:
    conn = load_connection(name)
    tunnelblick("disconnect", conn["name"])
    print(f"Tunnelblick is disconnecting {conn['name']!r}")


def cmd_status() -> None:
    """List the imported connections with their Tunnelblick state."""
    print("Imported connections:")
    names = imported_names()
    if not names:
        print("  none (make import PROFILE=...)")
        return
    try:
        states = tunnelblick_states()
        unknown = "not in Tunnelblick"
    except MacavpnError as e:
        states, unknown = {}, str(e)
    width = max(len(n) for n in names)
    for name in names:
        state = states.get(name)
        label = unknown if state is None else TUNNELBLICK_STATE_LABELS.get(state, f"connecting ({state})")
        print(f"  {name:<{width}}  {label}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    imp = sub.add_parser("import", help="add an Azure VPN profile to Tunnelblick")
    imp.add_argument("--openvpn-version", required=True, help="Tunnelblick OpenVPN version to use")
    imp.add_argument("profile", help="Azure VPN profile XML (azurevpnconfig.xml)")
    for cmd in ("token", "connect", "disconnect"):
        p = sub.add_parser(cmd)
        p.add_argument("name", nargs="?", help="connection name (profile <name>)")
        if cmd == "token":
            p.add_argument("--notify", action="store_true", help="report the result as a notification")
    sub.add_parser("ensure-token").add_argument("name", help="connection name (profile <name>)")
    sub.add_parser("status", help="imported connections and their Tunnelblick state")
    args = parser.parse_args(argv)
    try:
        if args.command == "status":
            cmd_status()
        elif args.command == "import":
            cmd_import(args.profile, args.openvpn_version)
        elif args.command == "token":
            cmd_token(args.name, notify_user=args.notify)
        elif args.command == "ensure-token":
            cmd_ensure_token(args.name)
        else:
            {"connect": cmd_connect, "disconnect": cmd_disconnect}[args.command](args.name)
    except MacavpnError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
