#!/usr/bin/env python3
"""Make one Windows ``python.exe`` run on another language's code page.

    python scripts/set_windows_code_page.py C:\\path\\to\\python.exe zh-TW

Changing the code page of the whole machine needs a restart. Since Windows 11
and Server 2025 a program can ask for one in its manifest (``activeCodePage``),
so CI can test Skylos on cp950 or cp936 with the interpreter users run.

Run it with a different interpreter than the one being changed: Windows does
not let a program that is running be rewritten.
"""

from __future__ import annotations

import argparse
import ctypes
import subprocess
import sys
from pathlib import Path

MANIFEST_TYPE = 24  # RT_MANIFEST
MANIFEST_NAME = 1  # CREATEPROCESS_MANIFEST_RESOURCE_ID
LOAD_AS_DATA = 0x2  # LOAD_LIBRARY_AS_DATAFILE
NAMESPACE = "http://schemas.microsoft.com/SMI/2019/WindowsSettings"
SETTINGS_END = b"</windowsSettings>"


def with_code_page(manifest: bytes, locale_name: str) -> bytes:
    if b"<activeCodePage" in manifest:
        raise ValueError("the manifest already names a code page")
    if manifest.count(SETTINGS_END) != 1:
        raise ValueError("the manifest has no single windowsSettings element")
    setting = f'<activeCodePage xmlns="{NAMESPACE}">{locale_name}</activeCodePage>'
    return manifest.replace(SETTINGS_END, setting.encode("ascii") + SETTINGS_END)


def _kernel32():
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    pointer, integer = ctypes.c_void_p, ctypes.c_uint32
    signatures = {
        "LoadLibraryExW": (pointer, [ctypes.c_wchar_p, pointer, integer]),
        "FreeLibrary": (ctypes.c_int, [pointer]),
        "FindResourceExW": (pointer, [pointer, pointer, pointer, ctypes.c_uint16]),
        "SizeofResource": (integer, [pointer, pointer]),
        "LoadResource": (pointer, [pointer, pointer]),
        "LockResource": (pointer, [pointer]),
        "BeginUpdateResourceW": (pointer, [ctypes.c_wchar_p, ctypes.c_int]),
        "UpdateResourceW": (
            ctypes.c_int,
            [pointer, pointer, pointer, ctypes.c_uint16, ctypes.c_char_p, integer],
        ),
        "EndUpdateResourceW": (ctypes.c_int, [pointer, ctypes.c_int]),
    }
    for name, (result, arguments) in signatures.items():
        function = getattr(kernel32, name)
        function.restype, function.argtypes = result, arguments
    return kernel32


def _checked(value):
    if not value:
        raise ctypes.WinError(ctypes.get_last_error())
    return value


def _read_manifest(kernel32, executable: Path) -> tuple[bytes, int]:
    module = _checked(kernel32.LoadLibraryExW(str(executable), None, LOAD_AS_DATA))
    try:
        for language in (1033, 0):
            found = kernel32.FindResourceExW(
                module, MANIFEST_TYPE, MANIFEST_NAME, language
            )
            if found:
                size = kernel32.SizeofResource(module, found)
                data = kernel32.LockResource(kernel32.LoadResource(module, found))
                return ctypes.string_at(_checked(data), size), language
    finally:
        kernel32.FreeLibrary(module)
    raise ValueError(f"{executable} has no manifest")


def set_code_page(executable: Path, locale_name: str) -> None:
    kernel32 = _kernel32()
    manifest, language = _read_manifest(kernel32, executable)
    changed = with_code_page(manifest, locale_name)
    update = _checked(kernel32.BeginUpdateResourceW(str(executable), False))
    _checked(
        kernel32.UpdateResourceW(
            update, MANIFEST_TYPE, MANIFEST_NAME, language, changed, len(changed)
        )
    )
    _checked(kernel32.EndUpdateResourceW(update, False))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("executable", type=Path)
    parser.add_argument("locale_name", help="for example zh-TW, zh-CN or ja-JP")
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("this only works on Windows")
    executable = args.executable.resolve(strict=True)
    set_code_page(executable, args.locale_name)
    check = "import locale; print(locale.getencoding())"
    result = subprocess.run(
        [str(executable), "-c", check], capture_output=True, check=True
    )
    print(f"{executable} now uses {result.stdout.decode('ascii').strip()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
