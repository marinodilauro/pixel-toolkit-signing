"""Policy, cross-repository transport and safe recovery regression tests."""

import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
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
                    api.download("/artifact", root / "tampered", len(data), "sha256:" + "a" * 64, 4096)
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

    def test_redirect_drops_auth_and_refuses_plain_http(self):
        request = c.urllib.request.Request("https://api.github.com/fixture")
        request.add_unredirected_header("Authorization", "Bearer disposable-fixture")
        handler = c.HttpsRedirect()
        target = handler.redirect_request(request, None, 302, "Found", {}, "https://storage.example/fixture")
        self.assertIsNone(target.get_header("Authorization"))
        with self.assertRaisesRegex(c.Rejected, "redirect"):
            handler.redirect_request(request, None, 302, "Found", {}, "http://storage.example/fixture")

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
