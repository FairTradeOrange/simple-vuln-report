"""Transport checks for the optional API extra, using synthetic data only."""

from contextlib import redirect_stdout
from importlib.util import find_spec
from io import StringIO
import os
from unittest import TestCase, skipUnless
from unittest.mock import patch


@skipUnless(find_spec("requests"), "requires the api extra")
class ApiSessionTest(TestCase):
    def test_example_verifies_tls_with_and_without_internal_ca(self):
        from examples.inspect_api import ReadSession, live_client

        for bundle in ("", "test-ca.pem"):
            env = {"NESSUS_API_URL": "https://demo.invalid", "NESSUS_API_KEY": "test",
                   "NESSUS_API_SECRET": "test", "NESSUS_CA_BUNDLE": bundle}
            with self.subTest(bundle=bundle), patch.dict(os.environ, env, clear=True), ReadSession() as session:
                client = live_client(session)
                with patch.object(session, "send") as send, redirect_stdout(StringIO()):
                    send.return_value.status_code = 200
                    send.return_value.request.path_url = "/scans"
                    send.return_value.json.return_value = {"scans": []}
                    self.assertEqual(client.list_scans(), [])
                    settings = send.call_args.kwargs
                    self.assertEqual(settings["verify"], bundle or True)
                    self.assertFalse(settings["allow_redirects"])
                    self.assertEqual(settings["timeout"], (5, 30))

    def test_session_defaults_and_history_alias(self):
        from nessus_api_client.nessus_api_client import NessusClient, build_session

        with build_session(timeout=12) as session, patch.object(session, "send") as send:
            client = NessusClient("https://demo.invalid", "test", "test", session)
            send.return_value.status_code = 200
            send.return_value.json.return_value = {"history": [{"id": 8}, {"history_id": 9}]}
            for method in (client.list_history, client.list_scan_history):
                self.assertEqual([run.history_id for run in method(1)], [8, 9])
            self.assertEqual(send.call_args.kwargs["timeout"], 12)
            self.assertFalse(send.call_args.kwargs["allow_redirects"])
            session.get("https://demo.invalid/", timeout=4)
            self.assertEqual(send.call_args.kwargs["timeout"], 4)
            retry = session.get_adapter("https://demo.invalid/").max_retries
            self.assertTrue(retry.is_retry("GET", 503))
            self.assertFalse(retry.is_retry("POST", 503))
