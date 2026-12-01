"""Staging-only signed package fixtures for the issue 670 rehearsal."""

import hashlib
import io
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile


def fixture(case, snapshot, verify):
    versions = {"old": "0.681-1", "changed": "0.681-1", "interrupted": "0.681-1",
                "bad-signature": "0.681-1", "higher": "0.682-1", "higher-changed": "0.682-1",
                "final": "0.683-1", "final-changed": "0.683-1", "finish": "0.684-1"}
    version = versions[case]
    abi = 4 if case in {"changed", "interrupted", "higher-changed", "final-changed"} else 3

    def archive(path, files, mode):
        with tarfile.open(path, mode) as out:
            for name, content in files.items():
                entry = tarfile.TarInfo(name)
                entry.size = len(content)
                out.addfile(entry, io.BytesIO(content))

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        # No production key or release is used. Each runner has a new ephemeral key.
        keyring = base / "gnupg"
        keyring.mkdir(mode=0o700)
        gpg = ["gpg", "--homedir", str(keyring), "--batch", "--pinentry-mode", "loopback", "--passphrase", ""]
        subprocess.run(gpg + ["--quick-generate-key", "ArchZFS staging fixture", "ed25519", "sign", "1d"], check=True)
        listing = subprocess.check_output(gpg + ["--with-colons", "--list-keys"], text=True)
        key = next(line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:"))

        def compile_(args, source):
            subprocess.run(["cc", "-nostdlib", "-shared", "-fPIC", "-x", "c", "-", *args],
                           cwd=base, input=source, text=True, check=True)

        compile_(["-o", "provider.so", f"-Wl,-soname,libdemo.so.{abi}"], "void fixture(void) {}")
        compile_(["-o", "consumer.so", "-Wl,--no-as-needed", "-x", "none", "./provider.so"],
                 "extern void fixture(void); void consumer(void) {fixture();}")
        filename = f"zfs-utils-{version}-x86_64.pkg.tar.zst"
        files = {".PKGINFO": f"pkgname = zfs-utils\npkgver = {version}\narch = x86_64\n".encode(),
                 f"usr/lib/consumer-{version}.so": (base / "consumer.so").read_bytes()}
        if case == "higher":
            files["usr/share/example"] = b"unrelated addition\n"
        archive(base / "package.tar", files, "w")
        subprocess.run(["zstd", "-q", base / "package.tar", "-o", base / filename], check=True)
        digest = hashlib.sha256((base / filename).read_bytes()).hexdigest()
        fields = {"NAME": "zfs-utils", "ARCH": "x86_64", "VERSION": version, "FILENAME": filename, "SHA256SUM": digest}
        desc = "\n\n".join(f"%{k}%\n{v}" for k, v in fields.items()) + "\n"
        db = "archzfs.db.tar.xz"
        archive(base / db, {f"zfs-utils-{version}/desc": desc.encode()}, "w:xz")
        names = [db, filename]
        for name in names:
            subprocess.run(gpg + ["--detach-sign", base / name], check=True)
        if case == "bad-signature":
            # Use a valid detached signature for a different file.
            shutil.copyfile(base / (filename + ".sig"), base / (db + ".sig"))
        release = {"id": 670, "assets": [{"name": n + suffix} for n in names for suffix in ("", ".sig")]}

        def verify_fixture(signature, path):
            verify(signature, path, key, keyring)

        try:
            return snapshot(release, lambda asset, dest: shutil.copyfile(base / asset["name"], dest), verify_fixture)
        finally:
            subprocess.run(["gpgconf", "--homedir", str(keyring), "--kill", "gpg-agent"], check=True)
