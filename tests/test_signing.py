"""Policy, cross-repository transport and safe recovery regression tests."""

import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.request import HTTPSHandler, build_opener
from urllib.response import addinfourl
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import channel as c
import sign

SHA = "a" * 40
APPROVAL = {"source_run": "52", "source_sha": SHA, "source_attempt": "2"}
PLAN = {"repository": c.SOURCE, "version": 1042, "run_id": 52, "run_attempt": 2, "sha": SHA}
CERT = c.REF + "cert-" + c.PIN


def source(**overrides):
    return {
        "repository": {"full_name": c.SOURCE}, "head_repository": {"full_name": c.SOURCE},
        "head_sha": SHA, "status": "completed", "conclusion": "success", "run_attempt": 2,
        "event": "pull_request", "path": ".github/workflows/android.yml", **overrides,
    }


def run_api(**overrides):
    return Mock(**{"json.side_effect": [{"full_name": c.SOURCE, "private": True}, source(**overrides)]})


class ScriptedHTTPS(HTTPSHandler):
    """Feed responses through urllib's actual redirect and HTTP error handlers."""

    def __init__(self, *responses):
        super().__init__()
        self.requests = []
        self.responses = iter(responses)

    def https_open(self, request):
        self.requests.append(request)
        status, headers, body = next(self.responses)
        response_headers = Message()
        for name, value in headers.items():
            response_headers[name] = value
        response = addinfourl(io.BytesIO(body), response_headers, request.full_url, status)
        response.msg = "Synthetic response"
        return response


class GitHubTransportTest(unittest.TestCase):
    TOKEN = "disposable-fixture"
    ZIP = f"https://api.github.com/repos/{c.SOURCE}/actions/artifacts/7/zip"
    RELEASE = f"https://api.github.com/repos/{c.SOURCE}/releases/assets/7"
    STORAGE = "https://storage.example/asset?signature=private-fixture"
    DATA = b"synthetic payload"
    DIGEST = "sha256:" + hashlib.sha256(DATA).hexdigest()

    def client(self, *responses):
        api = c.GitHub(self.TOKEN, phase="Collect private inputs")
        transport = ScriptedHTTPS(*responses)
        api.opener = build_opener(c.HttpsRedirect(), transport)
        return api, transport.requests

    def test_action_zip_uses_github_json_and_follows_redirect_without_token(self):
        api, requests = self.client((302, {"Location": self.STORAGE}, b""), (200, {}, self.DATA))
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "artifact.zip"
            api.download_artifact(7, output, len(self.DATA), self.DIGEST, 4096)
            self.assertEqual(self.DATA, output.read_bytes())
        self.assertEqual([self.ZIP, self.STORAGE], [request.full_url for request in requests])
        self.assertEqual("application/vnd.github+json", requests[0].get_header("Accept"))
        self.assertEqual("Bearer " + self.TOKEN, requests[0].get_header("Authorization"))
        self.assertIsNone(requests[1].get_header("Authorization"))

    def test_release_asset_requests_binary_and_handles_direct_or_redirected_download(self):
        for redirect in (False, True):
            with self.subTest(redirect=redirect), tempfile.TemporaryDirectory() as folder:
                responses = [(302, {"Location": self.STORAGE}, b"")] if redirect else []
                api, requests = self.client(*responses, (200, {}, self.DATA))
                output = Path(folder) / "receipt.json"
                api.download_release_asset(7, output, len(self.DATA), self.DIGEST, 4096)
                self.assertEqual(self.DATA, output.read_bytes())
                self.assertEqual(self.RELEASE, requests[0].full_url)
                self.assertEqual("application/octet-stream", requests[0].get_header("Accept"))
                self.assertEqual("Bearer " + self.TOKEN, requests[0].get_header("Authorization"))
                self.assertEqual(2 if redirect else 1, len(requests))
                if redirect:
                    self.assertIsNone(requests[1].get_header("Authorization"))

    def test_release_upload_sends_binary_and_expects_github_json(self):
        result = {"state": "uploaded", "name": "receipt.json", "size": len(self.DATA), "digest": self.DIGEST}
        api, requests = self.client((201, {}, c.canonical(result)))
        url = f"https://uploads.github.com/repos/{c.SOURCE}/releases/42/assets"
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "receipt.json"
            path.write_bytes(self.DATA)
            api.upload({"id": 42, "draft": True, "upload_url": url + "{?name}"}, path)
        self.assertEqual(1, len(requests))
        request = requests[0]
        self.assertEqual("POST", request.get_method())
        self.assertEqual(url + "?name=receipt.json", request.full_url)
        self.assertEqual("application/vnd.github+json", request.get_header("Accept"))
        self.assertEqual("application/octet-stream", request.get_header("Content-type"))
        self.assertEqual("Bearer " + self.TOKEN, request.get_header("Authorization"))

    def test_http_failure_identifies_endpoint_and_hop_without_private_data(self):
        cases = [
            ([(415, {}, self.DATA)], "GitHub API returned HTTP 415"),
            ([(302, {"Location": self.STORAGE}, b""), (403, {}, self.DATA)], "redirect target returned HTTP 403"),
        ]
        for responses, expected in cases:
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as folder:
                api, _ = self.client(*responses)
                with self.assertRaises(c.HttpFailure) as failure:
                    api.download_artifact(7, Path(folder) / "artifact.zip", len(self.DATA), self.DIGEST, 4096)
                self.assertEqual(f"Collect private inputs [Actions artifact ZIP] {expected}.", str(failure.exception))

    def test_redirect_refuses_plain_http_and_url_credentials(self):
        for location in ("http://storage.example/asset", "https://secret@storage.example/asset"):
            with self.subTest(location=location), tempfile.TemporaryDirectory() as folder:
                api, requests = self.client((302, {"Location": location}, b""))
                with self.assertRaisesRegex(c.Rejected, r"^Collect private inputs \[Actions artifact ZIP\] Unexpected GitHub redirect\.$"):
                    api.download_artifact(7, Path(folder) / "artifact.zip", len(self.DATA), self.DIGEST, 4096)
                self.assertEqual(1, len(requests))


class SigningPolicyTest(unittest.TestCase):
    def test_version_progresses_and_rejects_lower_retry(self):
        self.assertEqual(c.version_code(42), 1042)
        reserved = c.REF + "v1042-" + c.commitment(PLAN)
        self.assertEqual((True, c.commitment(PLAN), None), c.ledger([CERT, reserved], 1042))
        self.assertEqual((True, None, None), c.ledger([CERT, reserved], 1043))
        with self.assertRaisesRegex(c.Rejected, "newer"):
            c.ledger([CERT, reserved], 1041)

    def test_certificate_cannot_be_changed_or_removed(self):
        self.assertEqual((False, None, None), c.ledger([], 1042))
        for tags in ([c.REF + "cert-" + ("0" * 64)], [c.REF + "v1042-" + ("a" * 64)]):
            with self.assertRaisesRegex(c.Rejected, "certificate"):
                c.ledger(tags, 1042)

    def test_source_must_be_exact_private_same_repository_success(self):
        self.assertEqual(SHA, sign.approved_run(run_api(), APPROVAL)["head_sha"])
        with self.assertRaisesRegex(c.Rejected, "authorized"):
            sign.approved_run(run_api(head_repository={"full_name": "fork/else"}), APPROVAL)
        with self.assertRaisesRegex(c.Rejected, "source SHA"):
            sign.approved_run(run_api(head_sha="b" * 40), APPROVAL)
        with self.assertRaisesRegex(c.Rejected, "did not succeed"):
            sign.approved_run(run_api(conclusion="failure"), APPROVAL)

    def test_unfinished_main_run_is_rejected(self):
        with self.assertRaisesRegex(c.Rejected, "did not succeed"):
            sign.approved_run(run_api(event="push", status="in_progress", conclusion=None), APPROVAL)

    def test_attempt_selects_exact_unexpired_input(self):
        items = [{"id": i, "name": f"ptk-signing-input-native-a{i}", "expired": i == 3} for i in range(1, 4)]
        self.assertEqual(2, sign.artifact_for(items, "native", 2)["id"])
        with self.assertRaisesRegex(c.Rejected, "Missing"):
            sign.artifact_for(items, "native", 3)
        with self.assertRaisesRegex(c.Rejected, "latest"):
            sign.approved_run(run_api(run_attempt=3), APPROVAL)

    def test_digest_and_allowlisted_archive_entries(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            archive = root / "source.zip"
            with ZipFile(archive, "w") as output:
                for name in c.SOURCE_FILES:
                    output.writestr(name, b"fixture")
            data = archive.read_bytes()
            api = c.GitHub()
            with patch.object(api, "open", return_value=io.BytesIO(data)):
                with self.assertRaisesRegex(c.Rejected, "digest"):
                    api.download_artifact(7, root / "tampered", len(data), "sha256:" + "a" * 64, 4096)
            c.unpack_input(archive, root / "checked")
            with ZipFile(archive, "w") as output:
                output.writestr("../private-source", b"bad")
            with self.assertRaisesRegex(c.Rejected, "entries"):
                c.unpack_input(archive, root / "bad")

    def test_missing_credentials_cannot_fall_back(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(c.Rejected, "PTK_DEV_KEYSTORE_PASSWORD"):
                sign.sign(None, None)
            with self.assertRaisesRegex(c.Rejected, "PTK_PRIVATE_ACTIONS_READ_TOKEN"):
                sign.fetch(None, None)

    def test_wrong_configured_certificate_cannot_sign(self):
        with patch.dict(os.environ, {"PTK_DEV_KEYSTORE_PASSWORD": "fixture",
                                    "PTK_DEV_KEYSTORE_B64": "Zg==", "PTK_DEV_CERT_SHA256": "0" * 64}):
            with self.assertRaisesRegex(c.Rejected, "certificate pin"):
                sign.sign(None, None)

    def test_public_destination_cannot_receive_private_payloads(self):
        api = c.GitHub()
        with patch.object(api, "open") as transport:
            with self.assertRaisesRegex(c.Rejected, "authorized private"):
                api.upload({"id": 42, "draft": True, "upload_url":
                            f"https://uploads.github.com/repos/{c.SIGNER}/releases/42/assets{{?name}}"}, Path("private.apk"))
            transport.assert_not_called()

    def test_branch_without_signature_authority_cannot_write_ledger(self):
        api = Mock()
        with patch.dict(os.environ, {"GITHUB_REPOSITORY": c.SIGNER, "GITHUB_REF": "refs/heads/topic"}):
            with self.assertRaisesRegex(c.Rejected, "authorized main"):
                c.tag(api, CERT)
        api.json.assert_not_called()

    def test_public_workflow_has_serial_dispatch_and_no_public_upload(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/sign.yml").read_text()
        self.assertIn("github.ref == 'refs/heads/main'", workflow)
        self.assertIn("environment: development-apk-signing", workflow)
        self.assertIn("group: pixel-toolkit-development-publication", workflow)
        self.assertIn("cancel-in-progress: false", workflow)
        self.assertNotIn("upload-artifact", workflow)
        self.assertNotIn("pull_request", workflow)

    def test_effective_rulesets_and_main_only_environment_are_required(self):
        def controls(deployment):
            api = Mock()
            api.json.side_effect = [
                {"private": False, "default_branch": "main"},
                [{"type": rule} for rule in ("pull_request", "non_fast_forward", "deletion")],
                {"conditions": {"ref_name": {"include": [c.REF + "*"], "exclude": []}},
                 "rules": [{"type": "update"}, {"type": "deletion"}]},
                {"deployment_branch_policy": {"custom_branch_policies": True},
                 "protection_rules": [{"type": "required_reviewers", "reviewers": [{"id": 1}]}]},
            ]
            api.pages.side_effect = [[{"target": "tag", "enforcement": "active", "id": 9}], deployment]
            return api
        sign.check_controls(controls([{"type": "branch", "name": "main"}]))
        with self.assertRaisesRegex(c.Rejected, "main branch only"):
            sign.check_controls(controls([{"type": "branch", "name": "*"}]))

    def test_ambiguous_concurrent_reservations_fail_closed(self):
        with self.assertRaisesRegex(c.Rejected, "Conflicting"):
            c.ledger([CERT, c.REF + "v1042-" + "a" * 64, c.REF + "v1042-" + "b" * 64], 1042)

    def test_transfer_failure_keeps_draft_and_does_not_finalize(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            (work / "plan.json").write_bytes(c.canonical(PLAN))
            (work / "receipt.json").write_bytes(c.canonical({"source": PLAN}))
            api = Mock()
            api.json.side_effect = [{"full_name": c.SOURCE, "private": True}, {"id": 5}]
            api.pages.return_value = []
            api.upload.side_effect = c.Rejected("Synthetic transport failure.")
            ledger_api = Mock()
            ledger_api.json.return_value = [{"ref": CERT}, {"ref": c.REF + "v1042-" + c.commitment(PLAN)}]
            with self.assertRaisesRegex(c.Rejected, "Synthetic"):
                sign.transfer(api, ledger_api, work, None)
            self.assertEqual(1, ledger_api.json.call_count)
            self.assertFalse(any("DELETE" in args.args for args in api.json.call_args_list))

    def test_successful_transfer_uploads_receipt_last_then_finalizes(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            (work / "plan.json").write_bytes(c.canonical(PLAN))
            receipt = {"source": PLAN, "certificate": c.PIN, "apks":
                       {profile: {"size": 1, "sha256": hashlib.sha256(b"x").hexdigest()} for profile in c.PROFILES}}
            (work / "receipt.json").write_bytes(c.canonical(receipt))
            api, ledger_api = Mock(), Mock()
            api.json.side_effect = [{"full_name": c.SOURCE, "private": True}, {"id": 5}]
            api.pages.side_effect = [[], [{"name": "receipt.json"}, *[
                {"name": profile + ".apk", "size": 1, "digest": "sha256:" + receipt["apks"][profile]["sha256"]}
                for profile in c.PROFILES
            ]]]
            ledger_api.json.return_value = [{"ref": CERT}, {"ref": c.REF + "v1042-" + c.commitment(PLAN)}]
            with patch.dict(os.environ, {"GITHUB_REPOSITORY": c.SIGNER, "GITHUB_REF": "refs/heads/main", "GITHUB_SHA": SHA}):
                sign.transfer(api, ledger_api, work, None)
            self.assertEqual(list(c.ASSETS), [call.args[1].name for call in api.upload.call_args_list])
            self.assertIn(c.REF + "d1042-" + c.commitment(receipt), json.dumps(ledger_api.json.call_args.args[-1]))


if __name__ == "__main__":
    unittest.main()
