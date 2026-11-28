"""Development APK channel constants and cross-repository transport."""

import hashlib
import json
import os
import re
import shutil
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from zipfile import ZipFile

SOURCE = "marinodilauro/pixel-toolkit"
SIGNER = "marinodilauro/pixel-toolkit-signing"
PIN = "65a1986a97fd79aa50d0f69f8d5f2f2ca352c3740575baaa9c6605c2844b66ec"
PROFILES = ("standard", "native")
SOURCE_FILES = ("unsigned-debug.apk", "release-boundary.apk")
ASSETS = ("standard.apk", "native.apk", "receipt.json")
DRAFT = "ptk-signing-transfer-v"
REF = "refs/tags/ptk-dev/"
MAX_APK = 128 * 1024 * 1024
GITHUB_JSON = "application/vnd.github+json"
OCTET_STREAM = "application/octet-stream"


class Rejected(Exception):
    """A safe, fixed error category. Never include remote data in the message."""


class HttpFailure(Rejected):
    """An HTTP status with fixed operation and endpoint labels."""

    def __init__(self, status, phase, endpoint, server):
        self.status = status
        super().__init__(f"{phase} [{endpoint}] {server} returned HTTP {status}.")


def require(condition, message):
    if not condition:
        raise Rejected(message)


def secret(name):
    value = os.environ.pop(name, "")
    require(value, f"Configure {name} in the protected signing environment.")
    return value


def sha256(path):
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def canonical(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def commitment(data):
    return hashlib.sha256(canonical(data)).hexdigest()


def version_code(run_number):
    version = 1000 + run_number
    require(1001 <= version <= 2_100_000_000, "Development versionCode is out of range.")
    return version


class HttpsRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(newurl)
        # GitHub sends authenticated downloads to time-limited HTTPS storage URLs.
        require(req.get_method() == "GET" and target.scheme == "https" and target.hostname
                and target.username is None and target.password is None,
                "Unexpected GitHub redirect.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class GitHub:
    def __init__(self, token=None, *, phase="GitHub request"):
        self.token = token
        self.phase = phase
        self.opener = urllib.request.build_opener(HttpsRedirect())

    def open(self, path, method="GET", data=None, headers=None, *, accept=GITHUB_JSON, endpoint="API metadata"):
        url = path if path.startswith("https://") else "https://api.github.com" + path
        parsed = urllib.parse.urlsplit(url)
        require(parsed.netloc in {"api.github.com", "uploads.github.com"}, "Unexpected GitHub API origin.")
        request = urllib.request.Request(url, data=data, method=method, headers={
            "Accept": accept,
            "User-Agent": "pixel-toolkit-development-signing",
            "X-GitHub-Api-Version": "2026-03-10",
            **(headers or {}),
        })
        if self.token:
            # urllib deliberately does not forward unredirected headers to asset storage.
            request.add_unredirected_header("Authorization", "Bearer " + self.token)
        try:
            return self.opener.open(request, timeout=120)
        except urllib.error.HTTPError as error:
            with error:
                server = "GitHub API" if error.geturl() == url else "redirect target"
                raise HttpFailure(error.code, self.phase, endpoint, server) from None
        except Rejected as error:
            raise Rejected(f"{self.phase} [{endpoint}] {error}") from None
        except (OSError, ValueError):
            raise Rejected(f"{self.phase} [{endpoint}] GitHub transport failed.") from None

    def json(self, path, method="GET", payload=None, *, endpoint="API metadata"):
        headers = {"Content-Type": "application/json"} if payload is not None else None
        with self.open(path, method, canonical(payload) if headers else None, headers, endpoint=endpoint) as response:
            data = response.read(16 * 1024 * 1024 + 1)
        require(len(data) <= 16 * 1024 * 1024, "GitHub metadata is too large.")
        return json.loads(data) if data else None

    def pages(self, path, key=None, *, endpoint="API metadata"):
        for page in range(1, 101):
            result = self.json(f"{path}{'&' if '?' in path else '?'}per_page=100&page={page}", endpoint=endpoint)
            entries = result[key] if key else result
            yield from entries
            if len(entries) < 100:
                return
        raise Rejected("GitHub metadata pagination limit reached.")

    def download_artifact(self, artifact_id, destination, size, digest, maximum):
        # The Actions API negotiates the redirect, even though storage serves ZIP bytes.
        self._download(f"/repos/{SOURCE}/actions/artifacts/{int(artifact_id)}/zip", destination, size, digest, maximum,
                       accept=GITHUB_JSON, endpoint="Actions artifact ZIP")

    def download_release_asset(self, asset_id, destination, size, digest, maximum):
        self._download(f"/repos/{SOURCE}/releases/assets/{int(asset_id)}", destination, size, digest, maximum,
                       accept=OCTET_STREAM, endpoint="Release asset download")

    def _download(self, path, destination, size, digest, maximum, *, accept, endpoint):
        require(type(size) is int and 0 < size <= maximum, "Invalid download size.")
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest or ""), "Missing GitHub SHA-256 digest.")
        received = 0
        hashed = hashlib.sha256()
        with self.open(path, accept=accept, endpoint=endpoint) as source, destination.open("xb") as output:
            while block := source.read(1024 * 1024):
                received += len(block)
                require(received <= size, "Download exceeds the recorded size.")
                hashed.update(block)
                output.write(block)
        require(received == size and "sha256:" + hashed.hexdigest() == digest, "Download digest or size mismatch.")

    def upload(self, release, path):
        release_id = int(release["id"])
        expected = f"https://uploads.github.com/repos/{SOURCE}/releases/{release_id}/assets"
        require(release["upload_url"].split("{", 1)[0] == expected and release["draft"] is True,
                "Transfer destination is not the authorized private draft.")
        size = path.stat().st_size
        with path.open("rb") as data, self.open(
            expected + "?" + urllib.parse.urlencode({"name": path.name}), "POST", data, {
                "Content-Type": OCTET_STREAM, "Content-Length": str(size),
            }, endpoint="Release asset upload"
        ) as response:
            asset = json.load(response)
        require(asset.get("state") == "uploaded" and asset.get("name") == path.name
                and asset.get("size") == size and asset.get("digest") == "sha256:" + sha256(path),
                "GitHub did not confirm the transferred file digest.")


def require_private(api):
    repo = api.json("/repos/" + SOURCE, endpoint="repository metadata")
    require(repo.get("full_name") == SOURCE and repo.get("private") is True,
            "The application repository must be the authorized private destination.")


def unpack_input(archive, destination):
    destination.mkdir()
    with ZipFile(archive) as contents:
        require(sorted(contents.namelist()) == sorted(SOURCE_FILES), "Unexpected input archive entries.")
        for name in SOURCE_FILES:
            require(0 < contents.getinfo(name).file_size <= MAX_APK, "Invalid APK size.")
            with contents.open(name) as source, (destination / name).open("xb") as target:
                shutil.copyfileobj(source, target)


def apk_limits(path):
    with ZipFile(path) as apk:
        entries = apk.infolist()
        require(len(entries) <= 20000 and len({item.filename for item in entries}) == len(entries)
                and sum(item.file_size for item in entries) <= 512 * 1024 * 1024
                and all(item.file_size <= MAX_APK for item in entries), "APK archive limits exceeded.")


def refs(api):
    return [item["ref"] for item in api.json(f"/repos/{SIGNER}/git/matching-refs/tags/ptk-dev")]


def tag(api, name):
    require(os.environ.get("GITHUB_REPOSITORY") == SIGNER and os.environ.get("GITHUB_REF") == "refs/heads/main",
            "The signing ledger can only be written from its authorized main branch.")
    return api.json(f"/repos/{SIGNER}/git/refs", "POST", {"ref": name, "sha": os.environ["GITHUB_SHA"]})


def ledger(records, version):
    certificates = [name for name in records if name.startswith(REF + "cert-")]
    versions = {}
    for name in records:
        if match := re.fullmatch(re.escape(REF) + r"([vd])([1-9][0-9]*)-([0-9a-f]{64})", name):
            kind, code, digest = match.groups()
            key = (kind, int(code))
            require(key not in versions, "Conflicting publication tags.")
            versions[key] = digest
    require(certificates == [REF + "cert-" + PIN] or (not certificates and not versions),
            "Publication certificate continuity check failed.")
    highest = max((code for _, code in versions), default=0)
    require(version >= highest, "A newer version is already reserved.")
    return bool(certificates), versions.get(("v", version)), versions.get(("d", version))


def find_draft(api, version):
    matches = [item for item in api.pages(f"/repos/{SOURCE}/releases") if item["tag_name"] == DRAFT + str(version)]
    require(len(matches) <= 1 and all(item.get("draft") is True for item in matches),
            "The transfer release is ambiguous or is no longer private staging.")
    return matches[0] if matches else None


def checked_assets(api, release, receipt, path, download_apks):
    assets = {item["name"]: item for item in api.pages(f"/repos/{SOURCE}/releases/{release['id']}/assets",
                                                       endpoint="Release asset listing")}
    require(set(assets) == set(ASSETS), "The transfer is incomplete.")
    for profile in PROFILES:
        item = assets[profile + ".apk"]
        expected = receipt["apks"][profile]
        require(item["digest"] == "sha256:" + expected["sha256"] and item["size"] == expected["size"],
                "A transferred APK differs from the receipt.")
        if download_apks:
            api.download_release_asset(item["id"], path / item["name"], item["size"], item["digest"], MAX_APK)


def read_receipt(api, release, path):
    assets = list(api.pages(f"/repos/{SOURCE}/releases/{release['id']}/assets", endpoint="Release asset listing"))
    files = [item for item in assets if item["name"] == "receipt.json" and item.get("state") == "uploaded"]
    if not files:
        return None
    require(len(files) == 1, "Ambiguous transfer receipt.")
    item = files[0]
    output = path / "received-receipt.json"
    api.download_release_asset(item["id"], output, item["size"], item["digest"], 64 * 1024)
    return json.loads(output.read_bytes())
