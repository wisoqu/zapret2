import json
import shutil
import subprocess
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from webui.server import (
    Controller,
    _is_loopback_host_header,
    _sanitize_log_line,
    make_handler,
    normalize_domain,
    validate_settings,
)


class ValidationTests(unittest.TestCase):
    def test_domain_normalization_and_idn(self):
        self.assertEqual(normalize_domain(" Example.COM. "), "example.com")
        self.assertEqual(normalize_domain("пример.рф"), "xn--e1afmkfd.xn--p1ai")
        self.assertEqual(normalize_domain("192.0.2.10"), "192.0.2.10")

    def test_domain_rejects_urls_and_shell_metacharacters(self):
        for value in (
            "https://example.com/path",
            "example.com;touch /tmp/pwned",
            "$(id).example.com",
            "example.com:443",
            "bad..example.com",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_domain(value)

    def test_settings_reject_invalid_protocol_selection(self):
        with self.assertRaises(ValueError):
            validate_settings({"protocols": {"http": False, "tls12": False, "tls13": False, "quic": False}})
        with self.assertRaises(ValueError):
            validate_settings({"repeats": 0})
        with self.assertRaises(ValueError):
            validate_settings({"scanLevel": "shell"})

    def test_settings_merge_and_defaults(self):
        result = validate_settings({"domain": "iana.org", "protocols": {"quic": True}})
        self.assertEqual(result["domain"], "iana.org")
        self.assertTrue(result["protocols"]["http"])
        self.assertTrue(result["protocols"]["quic"])

    def test_loopback_host_validation(self):
        self.assertTrue(_is_loopback_host_header("127.0.0.1:8765"))
        self.assertTrue(_is_loopback_host_header("localhost:8765"))
        self.assertFalse(_is_loopback_host_header("example.com:8765"))
        self.assertFalse(_is_loopback_host_header("127.0.0.1.evil:8765"))

    def test_command_syntax_is_not_logged(self):
        self.assertIsNone(_sanitize_log_line("nfqws2 --filter-tcp=443 --lua-desync=fake"))
        self.assertEqual(_sanitize_log_line("cc -O2 -std=gnu99 -o nfqws2"), "Сборка исходников…")
        self.assertEqual(_sanitize_log_line("Стратегия запущена"), "Стратегия запущена")

    def test_custom_strategy_lines_are_tokenized_without_shell_execution(self):
        shell = shutil.which("sh")
        if shell is None:
            self.skipTest("POSIX sh is required to test the custom strategy parser")
        parser_script = Path(__file__).resolve().parents[2] / "blockcheck2.d" / "custom" / "10-list.sh"
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "should-not-exist"
            strategy_file = Path(directory) / "strategies.txt"
            strategy_file.write_text(
                f'--lua-init="$(touch {marker})" --lua-desync=luaexec:code="print(a b)"\n',
                encoding="utf-8",
            )
            snippet = (
                'TESTDIR="blockcheck2.d/custom"; . "$1"; '
                'pktws_curl_test_update() { shift 2; printf "<%s>\\n" "$@"; }; '
                'check_list test example.test "$2"'
            )
            result = subprocess.run(
                [shell, "-c", snippet, "test", str(parser_script), str(strategy_file)],
                text=True,
                capture_output=True,
                timeout=3,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(marker.exists(), "strategy text must never run through a shell")
            self.assertEqual(
                result.stdout.splitlines(),
                [
                    f"<--lua-init=$(touch {marker})>",
                    "<--lua-desync=luaexec:code=print(a b)>",
                ],
            )

    def test_custom_strategy_rejects_internal_field_delimiter(self):
        shell = shutil.which("sh")
        if shell is None:
            self.skipTest("POSIX sh is required to test the custom strategy parser")
        parser_script = Path(__file__).resolve().parents[2] / "blockcheck2.d" / "custom" / "10-list.sh"
        with tempfile.TemporaryDirectory() as directory:
            strategy_file = Path(directory) / "strategies.txt"
            strategy_file.write_text('--option="first' + chr(31) + 'second"\n', encoding="utf-8")
            snippet = (
                'TESTDIR="blockcheck2.d/custom"; . "$1"; '
                'pktws_curl_test_update() { echo CALLED; }; '
                'check_list test example.test "$2"; printf "status=%s\\n" "$?"'
            )
            result = subprocess.run(
                [shell, "-c", snippet, "test", str(parser_script), str(strategy_file)],
                text=True,
                capture_output=True,
                timeout=3,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "status=1")
            self.assertIn("invalid quotes", result.stderr)


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        config_path = Path(self.tempdir.name) / "settings.json"
        self.controller = Controller(demo=True, config_path=config_path)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.controller, demo=True))
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.server_address
        self.origin = f"http://{host}:{port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.controller.shutdown()
        self.thread.join(timeout=2)
        self.tempdir.cleanup()

    def request_json(self, path, payload=None, origin=None):
        headers = {}
        data = None
        method = "GET"
        if payload is not None:
            method = "POST"
            headers["Content-Type"] = "application/json"
            headers["Origin"] = origin or self.origin
            data = json.dumps(payload).encode("utf-8")
        request = Request(self.origin + path, data=data, headers=headers, method=method)
        with urlopen(request, timeout=3) as response:
            return response.status, json.loads(response.read().decode("utf-8"))

    def test_demo_start_is_simulated(self):
        status, state = self.request_json("/api/start", {"type": "profile", "profile": "standard"})
        self.assertEqual(status, 200)
        self.assertTrue(state["demo"])
        self.assertIn(state["status"], {"starting", "running"})

    def test_invalid_origin_is_rejected(self):
        with self.assertRaises(HTTPError) as error:
            self.request_json("/api/stop", {}, origin="http://attacker.example")
        self.assertEqual(error.exception.code, 403)

    def test_unknown_profile_does_not_start_anything(self):
        with self.assertRaises(HTTPError) as error:
            self.request_json("/api/start", {"type": "profile", "profile": "arbitrary-command"})
        self.assertEqual(error.exception.code, 400)
        self.assertEqual(self.controller.state()["status"], "stopped")

    def test_settings_api_rejects_url(self):
        with self.assertRaises(HTTPError) as error:
            self.request_json("/api/settings", {"domain": "https://example.com/"})
        self.assertEqual(error.exception.code, 400)


if __name__ == "__main__":
    unittest.main()
