"""Round trip using only synthetic files and a disposable recipient."""
import io
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import zipfile


def main():
    openssl = shutil.which("openssl")
    if not openssl:
        raise SystemExit("OpenSSL missing")
    seal = runpy.run_path(str(Path(__file__).resolve().parents[1] / "build/check-outputs.py"))["seal"]
    files = {"boot/boot-12gb.img": b"example boot", "kernel/kernel.macho": bytes(range(256)) * 256,
             "package.manifest.json": b"{}"}
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        cert, key = folder / "test.crt", folder / "test.key"
        subprocess.run([openssl, "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                        "-subj", "/CN=Fixture", "-keyout", str(key), "-out", str(cert)],
                       check=True, capture_output=True)
        seal(openssl, folder, files, cert)
        result = subprocess.run([openssl, "cms", "-decrypt", "-binary", "-inform", "DER",
                                 "-in", str(folder / "upgrade.cms"), "-recip", str(cert), "-inkey", str(key)],
                                check=True, capture_output=True)
        with zipfile.ZipFile(io.BytesIO(result.stdout)) as archive:
            if archive.namelist() != list(files) or any(archive.read(n) != data for n, data in files.items()):
                raise SystemExit("Synthetic upgrade mismatch")
    print("Synthetic encrypted upgrade recovered.")


if __name__ == "__main__":
    main()
