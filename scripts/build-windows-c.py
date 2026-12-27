#!/usr/bin/env python3
"""Build a self-contained MSVC DLL and consume its installed release archive."""

import argparse
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
EXPORTS = {
    "licenseseat_init", "licenseseat_activate", "licenseseat_validate",
    "licenseseat_deactivate", "licenseseat_check_entitlement",
    "licenseseat_verify_machine_file", "licenseseat_free",
}


def inspect_dll(dll: Path, arch: str) -> None:
    """Check the final PE, including unnamed exports and runtime imports."""
    data = dll.read_bytes()

    def word(offset):
        return struct.unpack_from("<H", data, offset)[0]

    def dword(offset):
        return struct.unpack_from("<I", data, offset)[0]

    pe = dword(0x3C)
    machine, magic, directories = (0x14C, 0x10B, 96) if arch == "x86" else (0x8664, 0x20B, 112)
    optional = pe + 24
    if (data[pe:pe + 4] != b"PE\0\0" or word(pe + 4) != machine or
            word(optional) != magic or not word(pe + 22) & 0x2000):
        raise ValueError(f"Expected a {arch} Windows DLL")

    def offset(rva):
        start = optional + word(pe + 20)
        for section in range(start, start + 40 * word(pe + 6), 40):
            relative = rva - dword(section + 12)
            if 0 <= relative < dword(section + 16):
                return dword(section + 20) + relative
        raise ValueError("Invalid PE directory address")

    def name(rva):
        start = offset(rva)
        return data[start:data.index(b"\0", start)].decode("ascii")

    exports = offset(dword(optional + directories))
    table = offset(dword(exports + 32))
    names = [name(dword(table + 4 * i)) for i in range(dword(exports + 24))]
    if sorted(names) != sorted(EXPORTS) or dword(exports + 20) != len(EXPORTS):
        raise ValueError(f"Unexpected C exports: {names}")

    descriptor = offset(dword(optional + directories + 8))
    dependencies = set()
    while dword(descriptor + 12):
        dependencies.add(name(dword(descriptor + 12)).lower())
        descriptor += 20
    # The release triplet links OpenSSL and the C/C++ runtimes statically.
    system = {
        "advapi32.dll", "bcrypt.dll", "crypt32.dll", "gdi32.dll", "iphlpapi.dll",
        "kernel32.dll", "normaliz.dll", "ntdll.dll", "ole32.dll", "oleaut32.dll",
        "psapi.dll", "secur32.dll", "shell32.dll", "user32.dll", "version.dll",
        "ws2_32.dll",
    }
    if "kernel32.dll" not in dependencies or dependencies - system:
        raise ValueError(f"Unexpected DLL dependencies: {sorted(dependencies)}")
    print(f"{arch} exports {names}, imports {sorted(dependencies)}")


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def build(arch: str, work: Path) -> None:
    platform = "Win32" if arch == "x86" else "x64"
    triplet = f"{arch}-windows-static"
    options = ["-G", "Visual Studio 17 2022", "-A", platform,
               "-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded"]
    build_dir = work / "sdk"
    package = work / "package"
    deps = work / "deps"
    run("cmake", "-S", ROOT, "-B", build_dir, *options,
        f"-DCMAKE_TOOLCHAIN_FILE={ROOT / 'vcpkg/scripts/buildsystems/vcpkg.cmake'}",
        f"-DVCPKG_TARGET_TRIPLET={triplet}", f"-DVCPKG_INSTALLED_DIR={deps}",
        "-DOPENSSL_USE_STATIC_LIBS=ON", "-DOPENSSL_MSVC_STATIC_RT=ON",
        "-DLICENSESEAT_BUILD_C_API=ON", "-DBUILD_SHARED_LIBS=OFF",
        "-DLICENSESEAT_BUILD_TESTS=OFF", "-DLICENSESEAT_BUILD_EXAMPLES=OFF")
    run("cmake", "--build", build_dir, "--config", "Release", "--target", "licenseseat_c")
    run("cmake", "--install", build_dir, "--config", "Release",
        "--component", "CBinding", "--prefix", package)
    shutil.copyfile(deps / triplet / "share/openssl/copyright", package / "OPENSSL-LICENSE.txt")
    for item in ("LICENSE", "THIRD_PARTY_LICENSES.md"):
        shutil.copy2(ROOT / item, package / item)
    shutil.copy2(ROOT / "bindings/c/README.md", package / "README.md")

    archive = work / f"licenseseat-c-windows-{arch}.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as output:
        for path in sorted(package.rglob("*")):
            if path.is_file():
                output.write(path, path.relative_to(package))

    # Test the actual archive after relocation, outside the build and vcpkg trees.
    installed = work / "installed"
    with zipfile.ZipFile(archive) as source:
        source.extractall(installed)
    for item in ("include/licenseseat/licenseseat.h", "lib/licenseseat_c.lib",
                 "share/licenseseat-c/LicenseSeat.bas", "share/licenseseat-c/LicenseSeat.pas",
                 "LICENSE", "THIRD_PARTY_LICENSES.md", "OPENSSL-LICENSE.txt", "README.md"):
        if (installed / item).stat().st_size == 0:
            raise ValueError(f"Empty archive entry: {item}")
    dll = installed / "bin/licenseseat_c.dll"
    inspect_dll(dll, arch)
    caller = work / "caller"
    run("cmake", "-S", ROOT / "tests/c-consumer", "-B", caller, *options,
        f"-DCMAKE_PREFIX_PATH={installed}")
    run("cmake", "--build", caller, "--config", "Release")
    executable = caller / "Release/licenseseat_c_consumer.exe"
    shutil.copy2(dll, executable.parent)
    run(executable, cwd=executable.parent,
        env={**os.environ, "PATH": str(Path(os.environ["SystemRoot"]) / "System32")})
    shutil.copy2(archive, ROOT / archive.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", choices=("x86", "x64"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT) as folder:
        build(args.arch, Path(folder))
