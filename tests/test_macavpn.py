"""Unit tests for macavpn.py (synthetic data only). Run: make test"""
from __future__ import annotations

import base64
import io
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from typing import ContextManager
from unittest import mock

import macavpn

GATEWAY = "azuregateway-11111111-2222-3333-4444-555555555555-abcdef012345.vpn.azure.com"
TENANT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
AUDIENCE = "41b23e61-6c1e-4545-b367-cd054e0ed4b4"
SECRET = "ab" * 256


def profile_xml(secret: str = SECRET, fqdn: str = GATEWAY, name: str = "test-net-con") -> str:
    return (
        f"<AzVpnProfile><name>{name}</name><serverlist><ServerEntry>"
        f"<fqdn>{fqdn}</fqdn></ServerEntry></serverlist><clientauth><type>aad</type><aad>"
        f"<tenant>https://login.microsoftonline.com/{TENANT}</tenant><audience>{AUDIENCE}</audience>"
        "</aad></clientauth><protocolconfig><sslprotocolConfig><transportprotocol>tcp</transportprotocol>"
        f"</sslprotocolConfig></protocolconfig><servervalidation><serversecret>{secret}</serversecret>"
        "</servervalidation></AzVpnProfile>"
    )


def load(xml: str) -> dict:
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "p.xml"
        path.write_text(xml)
        return macavpn.load_profile(str(path))


class ProfileTest(unittest.TestCase):
    def test_reads_entra_fields(self) -> None:
        p = load(profile_xml())
        self.assertEqual((p["name"], p["tenant_id"], p["audience"], p["gateways"]),
                         ("test-net-con", TENANT, AUDIENCE, [GATEWAY]))

    def test_reads_portal_profile_with_default_namespace(self) -> None:
        xml = profile_xml().replace(
            "<AzVpnProfile>",
            '<AzVpnProfile xmlns:i="http://www.w3.org/2001/XMLSchema-instance" '
            'xmlns="http://schemas.datacontract.org/2004/07/">', 1).replace("</tenant>", "/</tenant>")
        p = load(xml.replace("><", ">\r\n<"))
        self.assertEqual((p["name"], p["tenant_id"], p["gateways"]), ("test-net-con", TENANT, [GATEWAY]))

    def test_rejects_short_secret(self) -> None:
        with self.assertRaises(macavpn.MacavpnError):
            load(profile_xml(secret="ab" * 10))

    def test_rejects_unsafe_name(self) -> None:
        with self.assertRaises(macavpn.MacavpnError):
            load(profile_xml(name="bad name"))

    def test_certificate_name_from_gateway_host(self) -> None:
        self.assertEqual(macavpn.certificate_name([GATEWAY]),
                         "11111111-2222-3333-4444-555555555555.vpn.azure.com")

    def test_certificate_name_rejects_foreign_host(self) -> None:
        with self.assertRaises(macavpn.MacavpnError):
            macavpn.certificate_name(["vpn.example.com"])


class ConfigTest(unittest.TestCase):
    def test_config_value_rejects_directive_injection(self) -> None:
        for bad in ("a\nscript-security 2", "a b", "", "a;b"):
            with self.assertRaises(macavpn.MacavpnError):
                macavpn.config_value(bad)

    def test_render_config(self) -> None:
        cfg = macavpn.render_config(load(profile_xml()), "PEM", Path("/x/test.token"))
        lines = cfg.splitlines()
        self.assertIn(f"remote {GATEWAY} 443", lines)
        self.assertIn("verify-x509-name 11111111-2222-3333-4444-555555555555.vpn.azure.com name", lines)
        # Never auth-user-pass: Tunnelblick would freeze a copy of its file at import.
        self.assertIn("macavpn-token-file /x/test.token", lines)
        self.assertFalse([l for l in lines if l.startswith("auth-user-pass")])
        key = lines[lines.index("-----BEGIN OpenVPN Static key V1-----") + 1:
                    lines.index("-----END OpenVPN Static key V1-----")]
        self.assertEqual(len(key), 16)
        self.assertEqual("".join(key), SECRET)


class StateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        patcher = mock.patch.object(macavpn, "STATE_DIR", Path(self.tmp.name) / "state")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_write_private_is_0600(self) -> None:
        path = macavpn.STATE_DIR / "f.json"
        macavpn.write_private(path, "{}\n")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(path.read_text(), "{}\n")

    def test_saved_connection_has_no_secret_and_loads_without_name(self) -> None:
        macavpn.save_connection(load(profile_xml()))
        saved = (macavpn.STATE_DIR / "test-net-con.json").read_text()
        self.assertNotIn(SECRET, saved)
        self.assertEqual(macavpn.load_connection(None)["tenant_id"], TENANT)

    def test_load_connection_needs_name_when_several(self) -> None:
        macavpn.save_connection(load(profile_xml(name="one")))
        macavpn.save_connection(load(profile_xml(name="two")))
        with self.assertRaises(macavpn.MacavpnError):
            macavpn.load_connection(None)
        self.assertEqual(macavpn.load_connection("two")["name"], "two")

    def test_save_token_writes_credentials_file(self) -> None:
        macavpn.save_token("test-net-con", "eyJ.a-b_c")
        path = macavpn.token_path("test-net-con")
        self.assertEqual(path.read_text(), "AzureAD\neyJ.a-b_c\n")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_save_token_rejects_unexpected_characters(self) -> None:
        with self.assertRaises(macavpn.MacavpnError):
            macavpn.save_token("test-net-con", "abc\nscript-security 2")
        self.assertFalse(macavpn.token_path("test-net-con").exists())

    def fake_token(self, seconds_left: int) -> str:
        claims = json.dumps({"exp": int(time.time()) + seconds_left}).encode()
        return "eyJhbGciOiJub25lIn0." + base64.urlsafe_b64encode(claims).decode().rstrip("=") + ".sig"

    def test_token_seconds_left(self) -> None:
        self.assertEqual(macavpn.token_seconds_left("test-net-con"), 0)  # no file yet
        macavpn.save_token("test-net-con", self.fake_token(600))
        self.assertTrue(590 <= macavpn.token_seconds_left("test-net-con") <= 600)
        macavpn.save_token("test-net-con", self.fake_token(-60))
        self.assertEqual(macavpn.token_seconds_left("test-net-con"), 0)

    def test_ensure_token_valid_does_not_start_signin(self) -> None:
        macavpn.save_connection(load(profile_xml()))
        macavpn.save_token("test-net-con", self.fake_token(3600))
        with mock.patch.object(macavpn, "start_background_signin") as start:
            macavpn.cmd_ensure_token("test-net-con")
            start.assert_not_called()

    def test_ensure_token_fails_fast_when_signin_pending(self) -> None:
        macavpn.save_connection(load(profile_xml()))
        with mock.patch.object(macavpn, "start_background_signin") as start, \
                mock.patch.object(macavpn, "PRECONNECT_WAIT_S", 0.6):
            with self.assertRaises(macavpn.MacavpnError):
                macavpn.cmd_ensure_token("test-net-con")
            start.assert_called_once_with("test-net-con")

    def test_preconnect_drops_to_user_and_quotes(self) -> None:
        script = macavpn.render_preconnect("test-net-con", "some user", Path("/opt/x y/macavpn.py"))
        self.assertTrue(script.startswith("#!/bin/bash\n"))
        self.assertIn("user='some user'", script)
        self.assertIn('/bin/launchctl asuser "$uid" /usr/bin/sudo -u "$user" -H', script)
        self.assertIn("/usr/bin/python3 -I '/opt/x y/macavpn.py' ensure-token test-net-con", script)

    def test_load_connection_none_imported(self) -> None:
        with self.assertRaises(macavpn.MacavpnError):
            macavpn.load_connection(None)

    def osascript(self, stdout: str, returncode: int = 0, stderr: str = "") -> ContextManager[mock.Mock]:
        done = subprocess.CompletedProcess(["/usr/bin/osascript"], returncode, stdout, stderr)
        return mock.patch.object(macavpn.subprocess, "run", return_value=done)

    def test_tunnelblick_states_reads_name_and_state(self) -> None:
        with self.osascript("running\nother vpn\tEXITING\ntest-net-con\tCONNECTED\n\n"):
            self.assertEqual(macavpn.tunnelblick_states(),
                             {"other vpn": "EXITING", "test-net-con": "CONNECTED"})

    def test_tunnelblick_states_not_running(self) -> None:
        with self.osascript("\n"), self.assertRaisesRegex(macavpn.MacavpnError, "not running"):
            macavpn.tunnelblick_states()

    def test_tunnelblick_states_osascript_error(self) -> None:
        with self.osascript("", 1, "Not authorized to send Apple events to Tunnelblick. (-1743)"), \
                self.assertRaisesRegex(macavpn.MacavpnError, "-1743"):
            macavpn.tunnelblick_states()

    def status_lines(self, states: dict[str, str] | Exception) -> list[str]:
        out = io.StringIO()
        kind = "side_effect" if isinstance(states, Exception) else "return_value"
        with mock.patch.object(macavpn, "tunnelblick_states", **{kind: states}), \
                mock.patch("sys.stdout", out):
            macavpn.cmd_status()
        return out.getvalue().splitlines()

    def test_status_shows_tunnelblick_state_of_each_connection(self) -> None:
        for name in ("test-net-con", "b", "c", "d"):
            macavpn.save_connection({**load(profile_xml()), "name": name})
        lines = self.status_lines({"test-net-con": "CONNECTED", "b": "EXITING", "c": "AUTH"})
        self.assertEqual(lines, ["Imported connections:",
                                 "  b             disconnected",
                                 "  c             connecting (AUTH)",
                                 "  d             not in Tunnelblick",
                                 "  test-net-con  connected"])

    def test_status_reports_why_state_is_unknown(self) -> None:
        macavpn.save_connection(load(profile_xml()))
        lines = self.status_lines(macavpn.MacavpnError("Tunnelblick is not running"))
        self.assertEqual(lines, ["Imported connections:", "  test-net-con  Tunnelblick is not running"])

    def test_status_none_imported_does_not_ask_tunnelblick(self) -> None:
        with mock.patch.object(macavpn, "tunnelblick_states") as states:
            self.assertEqual(self.status_lines({}), ["Imported connections:", "  none (make import PROFILE=...)"])
            states.assert_not_called()


if __name__ == "__main__":
    unittest.main()
