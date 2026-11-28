"""Protected runner entry point. Treat artifacts as data and keep public logs sparse."""

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import channel as c
import verify_identity as identity
import verify_packaging as packaging


def quiet(*args, env=None, binary=False):
    result = subprocess.run(args, check=False, capture_output=True, env=env, timeout=120)
    c.require(result.returncode == 0, "A trusted SDK verification or signing command failed.")
    return result.stdout if binary else None


def insulate_checks(tool_dir, debug, release, profile, version, signed):
    c.apk_limits(debug)
    c.apk_limits(release)
    helpers = Path(__file__).resolve().parent
    options = ["--standard"] if profile == "standard" else []
    if not signed:
        options.append("--unsigned-debug")
    quiet(sys.executable, "-B", helpers / "verify_packaging.py", *options, tool_dir, debug, release)
    if signed:
        quiet(sys.executable, "-B", helpers / "verify_identity.py", profile, tool_dir, debug, str(version), c.PIN)
    else:
        # This module only reads the manifest and base versionCode.
        identity.verify_identity(tool_dir, debug, profile, version)


def check_controls(api):
    root = f"/repos/{c.SIGNER}"
    repo = api.json(root)
    c.require(repo.get("private") is False and repo.get("default_branch") == "main",
              "Expected the dedicated public signing repository and main branch.")
    branch = {rule["type"] for rule in api.json(root + "/rules/branches/main")}
    c.require({"pull_request", "non_fast_forward", "deletion"} <= branch,
              "Activate the main branch ruleset before provisioning secrets.")
    candidates = [rule for rule in api.pages(root + "/rulesets")
                  if rule.get("target") == "tag" and rule.get("enforcement") == "active"]
    for candidate in candidates:
        rule = api.json(root + f"/rulesets/{candidate['id']}")
        target = rule.get("conditions", {}).get("ref_name", {})
        types = {entry["type"] for entry in rule["rules"]}
        if c.REF + "*" in target.get("include", []) and not target.get("exclude") and {"update", "deletion"} <= types:
            break
    else:
        raise c.Rejected("Activate the immutable signing tag ruleset before provisioning secrets.")
    environment = root + "/environments/development-apk-signing"
    settings = api.json(environment)
    c.require((settings.get("deployment_branch_policy") or {}).get("custom_branch_policies") is True
              and any(rule["type"] == "required_reviewers" and rule.get("reviewers")
                      for rule in settings.get("protection_rules", [])),
              "Configure required reviewers and selected deployment branches.")
    deployments = list(api.pages(environment + "/deployment-branch-policies", "branch_policies"))
    c.require([(item.get("type"), item.get("name")) for item in deployments] == [("branch", "main")],
              "Limit the signing environment to the main branch only.")


def verify_controls(_work, _tools):
    check_controls(c.GitHub(c.secret("PTK_PUBLIC_LEDGER_TOKEN"), phase="Check public protections"))


def approved_run(api, inputs):
    run_id = inputs.get("source_run", "")
    sha = inputs.get("source_sha", "")
    attempt = inputs.get("source_attempt", "")
    c.require(re.fullmatch(r"[1-9][0-9]{0,17}", run_id) and re.fullmatch(r"[0-9a-f]{40}", sha)
              and re.fullmatch(r"[1-9][0-9]{0,5}", attempt), "Invalid reviewed source run, SHA or attempt.")
    c.require_private(api)
    run = api.json(f"/repos/{c.SOURCE}/actions/runs/{run_id}", endpoint="Actions run metadata")
    c.require(run["repository"]["full_name"] == c.SOURCE and run["head_repository"]["full_name"] == c.SOURCE,
              "The source run is not from the authorized repository.")
    c.require(run["head_sha"] == sha, "The source SHA does not match the approved commit.")
    c.require(run["path"].split("@")[0] == ".github/workflows/android.yml"
              and run["event"] in {"push", "pull_request", "workflow_dispatch"}
              and run["status"] == "completed" and run["conclusion"] == "success",
              "The source Android CI run did not succeed.")
    c.require(run["run_attempt"] == int(attempt), "The approved attempt is no longer the latest attempt.")
    return run


def artifact_for(items, profile, attempt):
    expected = f"ptk-signing-input-{profile}-a{attempt}"
    found = [item for item in items if item["name"] == expected and not item["expired"]]
    c.require(len(found) == 1, "Missing or ambiguous signing input for this run attempt.")
    return found[0]


def fetch(work, _tools):
    api = c.GitHub(c.secret("PTK_PRIVATE_ACTIONS_READ_TOKEN"), phase="Collect private inputs")
    inputs = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())["inputs"]
    run = approved_run(api, inputs)
    plan = {"repository": c.SOURCE, "run_id": run["id"], "run_attempt": run["run_attempt"],
            "sha": run["head_sha"], "version": c.version_code(run["run_number"]), "inputs": {}}
    artifacts = list(api.pages(f"/repos/{c.SOURCE}/actions/runs/{run['id']}/artifacts", "artifacts",
                               endpoint="Actions artifact listing"))
    work.mkdir(mode=0o700)
    for profile in c.PROFILES:
        item = artifact_for(artifacts, profile, run["run_attempt"])
        plan["inputs"][profile] = {"id": item["id"], "digest": item["digest"]}
        api.download_artifact(item["id"], work / f"{profile}.zip", item["size_in_bytes"], item["digest"],
                              2 * c.MAX_APK + 1024 * 1024)
    (work / "plan.json").write_bytes(c.canonical(plan))


def plan_of(work):
    return json.loads((work / "plan.json").read_bytes())


def verify_inputs(work, tools):
    plan = plan_of(work)
    for profile in c.PROFILES:
        path = work / profile
        archive = work / f"{profile}.zip"
        c.require("sha256:" + c.sha256(archive) == plan["inputs"][profile]["digest"], "Signing input changed after download.")
        c.unpack_input(archive, path)
        archive.unlink()
        insulate_checks(tools, path / c.SOURCE_FILES[0], path / c.SOURCE_FILES[1], profile, plan["version"], False)


def reserve(work, _tools):
    api = c.GitHub(c.secret("PTK_PUBLIC_LEDGER_TOKEN"), phase="Reserve version and certificate")
    plan = plan_of(work)
    version = plan["version"]
    encoded = c.commitment(plan)
    certificate, existing, completed = c.ledger(c.refs(api), version)
    c.require(existing in (None, encoded) and (not completed or existing == encoded),
              "This version is already reserved for another source build.")
    if not certificate:
        c.tag(api, c.REF + "cert-" + c.PIN)
    if not existing:
        c.tag(api, f"{c.REF}v{version}-{encoded}")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as result:
        print(f"completed={'true' if completed else 'false'}", file=result)


def sign(work, tools):
    password = c.secret("PTK_DEV_KEYSTORE_PASSWORD")
    encoded = c.secret("PTK_DEV_KEYSTORE_B64")
    c.require(os.environ.get("PTK_DEV_CERT_SHA256", "").lower() == c.PIN, "The configured certificate pin is incorrect.")
    # Only the two SDK calls see the password. No private transfer token is present in this step.
    env = {**os.environ, "PTK_DEV_KEYSTORE_PASSWORD": password}
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as folder:
        key = Path(folder) / "development.p12"
        key.write_bytes(base64.b64decode(encoded, validate=True))
        key.chmod(0o600)
        der = quiet("keytool", "-exportcert", "-storetype", "PKCS12", "-keystore", key, "-alias", "pixel-toolkit-dev",
                    "-storepass:env", "PTK_DEV_KEYSTORE_PASSWORD", env=env, binary=True)
        c.require(hashlib.sha256(der).hexdigest() == c.PIN, "The keystore does not match the fixed channel certificate.")
        for profile in c.PROFILES:
            quiet(tools / "apksigner", "sign", "--ks", key, "--ks-type", "PKCS12", "--ks-key-alias", "pixel-toolkit-dev",
                  "--ks-pass", "env:PTK_DEV_KEYSTORE_PASSWORD", "--key-pass", "env:PTK_DEV_KEYSTORE_PASSWORD",
                  "--v4-signing-enabled", "false", "--out", work / f"{profile}.apk",
                  work / profile / c.SOURCE_FILES[0], env=env)


def verify_outputs(work, tools):
    plan = plan_of(work)
    receipt = {"certificate": c.PIN, "source": plan, "apks": {}}
    for profile in c.PROFILES:
        apk = work / f"{profile}.apk"
        insulate_checks(tools, apk, work / profile / c.SOURCE_FILES[1], profile, plan["version"], True)
        receipt["apks"][profile] = {"sha256": c.sha256(apk), "size": apk.stat().st_size}
    (work / "receipt.json").write_bytes(c.canonical(receipt))


def transfer(api, ledger_api, work, tools):
    c.require_private(api)
    plan = plan_of(work)
    version = plan["version"]
    _, reserved, completed = c.ledger(c.refs(ledger_api), version)
    c.require(reserved == c.commitment(plan) and not completed, "Publication reservation is missing or already completed.")
    receipt = json.loads((work / "receipt.json").read_bytes())
    release = c.find_draft(api, version)
    if release:
        with tempfile.TemporaryDirectory(dir=work) as directory:
            recovery = Path(directory)
            previous = c.read_receipt(api, release, recovery)
            if previous:
                c.require(previous["source"] == plan and previous["certificate"] == c.PIN,
                          "Existing draft receipt does not match the approved build.")
                c.checked_assets(api, release, previous, recovery, download_apks=True)
                for profile in c.PROFILES:
                    insulate_checks(tools, recovery / f"{profile}.apk", work / profile / c.SOURCE_FILES[1],
                                     profile, version, True)
                c.tag(ledger_api, f"{c.REF}d{version}-{c.commitment(previous)}")
                return
        # No receipt was uploaded. Delete only this reserved, private draft and retry the complete pair.
        api.json(f"/repos/{c.SOURCE}/releases/{release['id']}", "DELETE")
    release = api.json(f"/repos/{c.SOURCE}/releases", "POST", {
        "tag_name": c.DRAFT + str(version), "name": c.DRAFT + str(version), "draft": True,
    })
    for name in c.ASSETS:  # Receipt is last. A failure leaves an unpublished draft for a safe retry.
        api.upload(release, work / name)
    c.checked_assets(api, release, receipt, work, download_apks=False)
    c.tag(ledger_api, f"{c.REF}d{version}-{c.commitment(receipt)}")


def deliver(work, tools):
    phase = "Transfer and finalize"
    transfer(c.GitHub(c.secret("PTK_PRIVATE_RELEASE_WRITE_TOKEN"), phase=phase),
             c.GitHub(c.secret("PTK_PUBLIC_LEDGER_TOKEN"), phase=phase), work, tools)


def main():
    parser = argparse.ArgumentParser()
    actions = {"verify-controls": verify_controls, "fetch": fetch, "verify-inputs": verify_inputs, "reserve": reserve,
               "sign": sign, "verify-outputs": verify_outputs, "deliver": deliver}
    parser.add_argument("action", choices=actions)
    parser.add_argument("workspace", type=Path)
    parser.add_argument("build_tools", type=Path)
    args = parser.parse_args()
    c.require(os.environ.get("GITHUB_REPOSITORY") == c.SIGNER and os.environ.get("GITHUB_REF") == "refs/heads/main"
              and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch",
              "Only a manual dispatch on the authorized signing main branch may run these commands.")
    actions[args.action](args.workspace, args.build_tools)
    print(f"{args.action} passed.")


if __name__ == "__main__":
    try:
        main()
    except c.Rejected as error:
        sys.exit(str(error))
    except (Exception, SystemExit) as error:
        # CLI usage exits, SDK errors, and malformed ZIP/JSON can carry input data in exception strings.
        if isinstance(error, SystemExit) and error.code in (0, None):
            raise
        sys.exit("Signing stopped because an input or trusted tool check failed.")
