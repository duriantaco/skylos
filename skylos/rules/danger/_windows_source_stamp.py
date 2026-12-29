"""Recheck a Windows source file against its open-handle stamp by name."""

import ctypes
import stat

_FILE_STAT_BASIC_BY_NAME_INFO = 3
_UNIX_EPOCH_TICKS = 116_444_736_000_000_000
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x800


class _FileStatBasicInformation(ctypes.Structure):
    """FILE_STAT_BASIC_INFORMATION from winnt.h, including the full file ID."""

    _fields_ = [
        ("FileId", ctypes.c_int64),
        ("CreationTime", ctypes.c_int64),
        ("LastAccessTime", ctypes.c_int64),
        ("LastWriteTime", ctypes.c_int64),
        ("ChangeTime", ctypes.c_int64),
        ("AllocationSize", ctypes.c_int64),
        ("EndOfFile", ctypes.c_int64),
        ("FileAttributes", ctypes.c_uint32),
        ("ReparseTag", ctypes.c_uint32),
        ("NumberOfLinks", ctypes.c_uint32),
        ("DeviceType", ctypes.c_uint32),
        ("DeviceCharacteristics", ctypes.c_uint32),
        ("Reserved", ctypes.c_uint32),
        ("VolumeSerialNumber", ctypes.c_uint64),
        ("FileId128", ctypes.c_ubyte * 16),
    ]


def _load_query():
    try:
        library = ctypes.WinDLL(
            "api-ms-win-core-file-l2-1-4.dll", winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32
        )
        query = library.GetFileInformationByName
    except (AttributeError, OSError):
        return None
    query.argtypes = (ctypes.c_wchar_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
    query.restype = ctypes.c_int
    return query


_query = _load_query()


def _file_info(path: str) -> _FileStatBasicInformation | None:
    if _query is None:
        return None
    info = _FileStatBasicInformation()
    if not _query(
        path, _FILE_STAT_BASIC_BY_NAME_INFO, ctypes.byref(info), ctypes.sizeof(info)
    ):
        return None
    return info


def matches_file_stamp(path: str, stamp: tuple[int, ...]) -> bool:
    """Only an exact match can avoid reopening the file for fstat."""
    info = _file_info(path)
    if info is None:
        return False
    flags = info.FileAttributes
    if flags & (
        stat.FILE_ATTRIBUTE_DIRECTORY
        | stat.FILE_ATTRIBUTE_REPARSE_POINT
        | stat.FILE_ATTRIBUTE_DEVICE
    ):
        return False
    inode = int.from_bytes(info.FileId128, "little")
    if not inode or not info.VolumeSerialNumber or not info.ChangeTime:
        return False
    # CPython's Windows fstat derives regular-file permissions from READONLY.
    permissions = 0o444 if flags & stat.FILE_ATTRIBUTE_READONLY else 0o666
    return stamp == (
        stat.S_IFREG | permissions,
        info.VolumeSerialNumber,
        inode,
        info.EndOfFile,
        (info.LastWriteTime - _UNIX_EPOCH_TICKS) * 100,
        (info.ChangeTime - _UNIX_EPOCH_TICKS) * 100,
    )
