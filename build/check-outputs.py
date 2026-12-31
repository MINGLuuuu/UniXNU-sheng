"""Fail closed on a changed sheng target, installation or encryption recipient."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import uuid
import zipfile


OS_PROFILE = "macos-27.3-26C5035r"
ROOT = Path("UniXNU/out/sheng") / OS_PROFILE / "sheng_macos"
RECIPIENT = Path("build/upgrade-recipient.pem")
CERT_HASH = "18211b9eb9a5a9d4e7edf646d41f452610922bef657cb1d171311b941efc427e"
PROFILES = json.loads(Path(__file__).with_name("profiles.json").read_bytes())
KEYBAG = {"08": "aks-keybag=0", "09": "aks-keybag=1"}
REPOS = {"device": "device", "unixnu": "UniXNU", "nativemetal": "NativeMetal", "uefi": "uefi-sheng"}
MODULES = {
    "driver:ShengUfs": "d9cdb02ce0f9a601224612cbbc791dc71c101801",
    "driver:DarwinBoot": "e27fa7b0708023282b7bc9850e2b913efe96b51c",
    "driver:Ath12kWifi": "247804bdb864f8ac7c7f3f105ed00954ebaae171",
    "driver:AppleKeyStoreState": "25b0619fcd700be9e3d0289c7a6b7404a6f69df5",
    "driver:GopFramebuffer": "9c23b508716d5aef18e2cbc319fcb7c8c1e00444",
    "soc:sm8550": "e595ea04228e89752c1081a75bdcdbc513c473d9",
}


def require(ok, label):
    if not ok:
        raise SystemExit(f"Rejected sheng build ({label}).")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check_sources(pins):
    for key, repo in REPOS.items():
        def git(*args):
            return subprocess.check_output(["git", "-C", repo, *args], text=True, stderr=subprocess.DEVNULL)

        require(git("rev-parse", "HEAD").strip() == pins[key], "source revision")
        git("diff", "--quiet", "HEAD", "--")
        if key in ("device", "unixnu"):
            links = git("submodule", "status", "--recursive").splitlines()
            require(links and all(line.startswith(" ") for line in links), "submodule revisions")


def check_firmware(temp):
    header = Path("device/drivers/ShengUfs/RootLayout.h").read_bytes()
    require(header.count(b'static const char wanted[] = "unixnu";') == 1 and
            b'no userdata partition' not in header, "dedicated partition")
    manifest = json.loads(Path("device/firmware/fingerprint/manifest.json").read_bytes())
    stage = temp / "sheng-fp-preflight" / manifest["prefix"]
    for name in ("fpcsheng.mbn", "keymint.mbn"):
        spec = manifest["files"][name]
        data = (stage / name).read_bytes()
        require(len(data) == spec["bytes"] and digest(data) in [spec["sha256"], *spec.get("alt_sha256", [])], name)


def check_seed(temp):
    expected = json.loads((temp / "seed-expected.json").read_bytes())
    seed_hash = expected["seed_sha256"]
    volume = uuid.UUID(expected["volume_uuid"])
    inputs = json.loads((ROOT / "runtime/inputs.json").read_bytes())
    require(digest((ROOT / "runtime/data.dbr").read_bytes()) == seed_hash and
            inputs["inputs"]["data_ramdisk"]["sha256"] == seed_hash and
            uuid.UUID(inputs["data_volume_uuid"]) == volume, "installation identity")
    return seed_hash, volume


def check_manifest(doc, pins, seed_hash, volume):
    require(doc["device"] == "sheng" and doc["configuration"] == "sheng_macos_defconfig" and
            doc["os_profile"] == OS_PROFILE, "target")
    revisions = {**MODULES, "package:device": pins["device"], "package:main": pins["unixnu"],
                 "driver:NativeMetal": pins["nativemetal"]}
    require(all(doc["revisions"].get(k) == v for k, v in revisions.items()), "module revision")
    runtime = doc["runtime"]
    require(runtime["inputs"]["data_ramdisk"] == seed_hash and
            uuid.UUID(runtime["data_volume_uuid"]) == volume, "packaged installation identity")
    args = doc["kernel_command_line"].split()
    require(not any("reset" in a.lower() for a in args), "reset flag")
    allowed = [flag for profile, flag in KEYBAG.items() if pins == PROFILES[profile]]
    require(len(allowed) == 1, "profile selection")
    for flag in ("aks-data-identity=1", allowed[0], "fingerprint=1", "data-persist=2", "gpu-addon=1"):
        key = flag.partition("=")[0]
        require([a for a in args if a.partition("=")[0].lstrip("-").lower() == key] == [flag], "boot flags")


def validated_files(pins, seed_hash, volume):
    files = {"package.manifest.json": (ROOT / "package.manifest.json").read_bytes()}
    doc = json.loads(files["package.manifest.json"])
    check_manifest(doc, pins, seed_hash, volume)
    for key, path in {"boot.img": "boot/boot-12gb.img", "kernel.macho": "kernel/kernel.macho"}.items():
        record = doc["outputs"][key]
        data = (ROOT / path).read_bytes()
        require(record["bytes"] == len(data) and record["sha256"] == digest(data), key)
        files[path] = data

    boot = files["boot/boot-12gb.img"]
    size, ramdisk, _, header = struct.unpack_from("<4I", boot, 8)
    version, = struct.unpack_from("<I", boot, 40)
    sig, = struct.unpack_from("<I", boot, 1580)
    pages = 1 + (size + 4095) // 4096 + (sig + 4095) // 4096
    require(boot.startswith(b"ANDROID!") and version == 4 and header == 1584 and
            size > 64 and ramdisk == 0 and pages * 4096 <= len(boot), "Android boot image")
    kernel = files["kernel/kernel.macho"]
    require(kernel.count(b"no unixnu partition\0") == 1 and kernel.count(b"duplicate unixnu partition\0") == 1 and
            b"no userdata partition\0" not in kernel and b"no unixnu/userdata partition\0" not in kernel,
            "kernel partition selector")
    require(kernel.count(str(volume).upper().encode("ascii")) == 1, "kernel Data volume binding")
    return files


def seal(openssl, temp, files, recipient=RECIPIENT):
    # Keep the plaintext in memory. Some Windows pipes report bogus seek offsets to ZipFile.
    output = temp / "upgrade.cms"
    require(not output.exists() and not output.is_symlink(), "pre-existing output")
    with tempfile.TemporaryDirectory(dir=temp) as stage:
        sealed = Path(stage) / "upgrade.cms"
        cmd = [openssl, "cms", "-encrypt", "-binary", "-aes-256-gcm", "-outform", "DER",
               "-out", str(sealed), "-recip", str(recipient), "-keyopt", "rsa_padding_mode:oaep"]
        with io.BytesIO() as buf:
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=2) as archive:
                for name, data in files.items():
                    archive.writestr(name, data)
            proc = subprocess.run(cmd, input=buf.getvalue(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        require(proc.returncode == 0 and sealed.stat().st_size > 0, "encryption")
        sealed.rename(output)


def main():
    profile = os.environ["PROFILE"]
    require(profile in KEYBAG, "unsupported profile")
    require(not RECIPIENT.is_symlink() and digest(RECIPIENT.read_bytes()) == CERT_HASH, "recipient")
    temp = Path(os.environ["RUNNER_TEMP"])
    pins = PROFILES[profile]
    step = sys.argv[1]
    if step == "sources":
        check_sources(pins)
    elif step == "firmware":
        check_firmware(temp)
    elif step == "restored":
        check_seed(temp)
    elif step == "seal":
        seal(sys.argv[2], temp, validated_files(pins, *check_seed(temp)))
    else:
        raise SystemExit("Unknown build step.")
    print(f"Sheng {step} check passed.")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Do not put paths, platform identifiers, manifest data or subprocess output in CI logs.
        raise SystemExit("Sheng validation or encryption failed.") from None
