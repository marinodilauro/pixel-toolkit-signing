"""Verify the packaged NDK PoC and the release boundary on an Android SDK build host."""

import argparse
import re
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZIP_STORED, ZipFile

LIBRARY = "lib/arm64-v8a/libptk_native_probe.so"
PAGE = 16 * 1024
BRIDGE = b"Lcom/pixeltoolkit/integration/linux/NativeProbeBridge;"
ENGINE = b"Lcom/pixeltoolkit/core/linux/LinuxExecutionEngine;"
ENGINE_UI = b"Lcom/pixeltoolkit/app/spike/EngineProbePanelKt;"
UTILITY_UI = b"Lcom/pixeltoolkit/app/spike/UtilitiesPanelKt;"
SECURITY_UI = b"Lcom/pixeltoolkit/app/spike/FileSecurityPanelKt;"
SECURITY_BRIDGE = b"Lcom/pixeltoolkit/integration/linux/NativeSecurityBridge;"
SECURITY_ASSETS = "assets/native-libraries/"
FIXTURE = "assets/native-test/public-loopback-key.p12"
UTILITY_CORE = b"Lcom/pixeltoolkit/core/linux/CoreUtilities;"
PREVIEW = b"Lcom/pixeltoolkit/app/spike/RuntimeSpikeScreenKt;"
RUNNER = b"Lcom/pixeltoolkit/spike/linux/LocalProbeRuntime;"


def require(condition, explanation):
    if not condition:
        raise SystemExit(explanation)


def output(*command):
    return subprocess.check_output(command, text=True)


def dex_contains(package, marker):
    return any(marker in package.read(name) for name in package.namelist()
               if re.fullmatch(r"classes[0-9]*\.dex", name))


def verify_elf(name, payload):
    with tempfile.TemporaryDirectory() as folder:
        library = Path(folder) / Path(name).name
        library.write_bytes(payload)
        elf = output("readelf", "-h", "-lW", "-dW", "--dyn-syms", library)
        require(re.search(r"Machine:\s+AArch64\b", elf), f"{name} must be AArch64")
        loads = [line.split() for line in elf.splitlines() if line.strip().startswith("LOAD ")]
        require(loads, f"{name} must contain loadable segments")
        for segment in loads:
            offset, address, align = (int(segment[index], 16) for index in (1, 2, -1))
            require(align >= PAGE and offset % PAGE == address % PAGE, f"{name}: misaligned PT_LOAD {segment}")
        if name == LIBRARY:
            require("[libc.so]" in elf and "[libc.so.6]" not in elf, "Expected Android libc dependency")
            needed = set(re.findall(r"Shared library: \[([^]]+)\]", elf))
            require(needed == {"libandroid.so", "libdl.so", "libm.so", "libc.so"},
                    f"Unexpected native dependencies: {needed}")
            undefined = re.findall(r"\bUND\s+([^\s@]+)", elf)
            require(not any(re.match(r"(curl_|magic_|OPENSSL_|SSL_|X509_)", name) for name in undefined),
                    "Unresolved static dependency symbol")
            for method in ("versions", "identify", "transfer"):
                require(f"Java_com_pixeltoolkit_integration_linux_NativeSecurityBridge_{method}" in elf,
                        f"Missing library JNI binding for {method}")
            for method in ("evaluate", "work", "capture"):
                require(f"Java_com_pixeltoolkit_integration_linux_NativeProbeBridge_{method}" in elf,
                        f"Missing JNI binding for {method}")
        print(f"{library.name}: {len(loads)} AArch64 PT_LOAD segments aligned for 4 KiB and 16 KiB")


def verify_apks(build_tools, debug_apk, release_apk, standard=False, unsigned_debug=False):
    debug_id = "com.pixeltoolkit.app" if standard else "com.pixeltoolkit.app.nativespike"
    packages = [(debug_apk, debug_id)]
    if release_apk is not None:
        packages.append((release_apk, "com.pixeltoolkit.app"))
    for apk, name in packages:
        badging = output(build_tools / "aapt2", "dump", "badging", apk)
        require(f"package: name='{name}'" in badging, f"Unexpected app ID in {apk}")
        require(re.search(r"^(?:minSdkVersion|sdkVersion):'29'$", badging, re.MULTILINE), f"Wrong minSdk in {apk}")
        require("targetSdkVersion:'36'" in badging, f"Wrong targetSdk in {apk}")

    with ZipFile(debug_apk) as package:
        require(package.testzip() is None, "Debug APK ZIP integrity failed")
        probes = [name for name in package.namelist() if name.endswith("/libptk_native_probe.so")]
        expected = [] if standard else [LIBRARY]
        require(probes == expected, f"Unexpected probe libraries: {probes}")
        require(all(dex_contains(package, marker) for marker in (BRIDGE, ENGINE, ENGINE_UI, UTILITY_UI, UTILITY_CORE)),
                "Missing debug engine or JNI bridge")
        for asset in ("magic.mgc", "NOTICE.txt", "OpenSSL-LICENSE.txt", "curl-LICENSE.txt", "file-LICENSE.txt"):
            require(((SECURITY_ASSETS + asset) in package.namelist()) != standard, f"Unexpected asset: {asset}")
        require((FIXTURE in package.namelist()) != standard, "Unexpected TLS fixture presence")
        if not standard:
            require(package.getinfo(SECURITY_ASSETS + "magic.mgc").compress_type == ZIP_STORED,
                    "Map the signature database directly from the APK")
            for asset in (LIBRARY, SECURITY_ASSETS + "magic.mgc"):
                print(f"{asset}: {package.getinfo(asset).file_size:,} bytes")
        print(f"{debug_id} APK: {debug_apk.stat().st_size:,} bytes")
        for name in package.namelist():
            if name.startswith("lib/arm64-v8a/") and name.endswith(".so"):
                require(package.getinfo(name).compress_type == ZIP_STORED, f"{name} must remain uncompressed")
                verify_elf(name, package.read(name))

    subprocess.run([build_tools / "zipalign", "-c", "-P", "16", "4", debug_apk], check=True)
    if unsigned_debug:
        signature = subprocess.run([build_tools / "apksigner", "verify", debug_apk], text=True, capture_output=True)
        require(signature.returncode != 0 and "Missing META-INF/MANIFEST.MF" in signature.stderr,
                "Expected an unsigned debug APK")
    else:
        subprocess.run([build_tools / "apksigner", "verify", debug_apk], check=True)
    manifest = output(build_tools / "aapt2", "dump", "xmltree", debug_apk, "--file", "AndroidManifest.xml")
    require(not re.search(r"testOnly.*(?:true|0xffffffff)", manifest), "The APK must be installable from Files")
    require(re.search(r"extractNativeLibs.*(?:false|0x0)\s*$", manifest, re.MULTILINE),
            "Android must load native code from the APK without extracting it")
    print("Debug APK: verified ZIP integrity and 16 KiB alignment")

    if release_apk is None:
        return
    with ZipFile(release_apk) as package:
        require(package.testzip() is None, "Release APK ZIP integrity failed")
        require(not any(name.endswith("/libptk_native_probe.so") for name in package.namelist()), "Native library in release")
        require(not any(name.startswith(SECURITY_ASSETS) or name == FIXTURE for name in package.namelist()), "Native assets in release")
        require(not any(dex_contains(package, marker) for marker in
                        (BRIDGE, ENGINE, ENGINE_UI, UTILITY_UI, UTILITY_CORE, SECURITY_UI, SECURITY_BRIDGE, PREVIEW, RUNNER)),
                "Probe code in release")
    resources = output(build_tools / "aapt2", "dump", "resources", release_apk)
    require(not any(prefix in resources for prefix in ("native_spike_", "runtime_spike_", "engine_spike_", "utilities_title", "file_security_title")),
            "Probe resources in release")
    print("Release APK: spike library, UI, runners and resources absent")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--standard", action="store_true")
    parser.add_argument("--unsigned-debug", action="store_true")
    parser.add_argument("build_tools", type=Path)
    parser.add_argument("debug_apk", type=Path)
    parser.add_argument("release_apk", type=Path)
    args = parser.parse_args()
    verify_apks(**vars(args))
