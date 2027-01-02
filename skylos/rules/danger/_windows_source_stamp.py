"""Recheck a Windows source file against its open-handle stamp by name."""

import ctypes
import stat
import weakref
from functools import lru_cache

_FILE_STAT_BASIC_BY_NAME_INFO = 3
_UNIX_EPOCH_TICKS = 116_444_736_000_000_000
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x800
_WAIT_TIMEOUT = 258
_FILE_NOTIFY_CHANGE_FILE_NAME = 0x01
_FILE_NOTIFY_CHANGE_DIR_NAME = 0x02
_FILE_NOTIFY_CHANGE_SIZE = 0x08
_FILE_NOTIFY_CHANGE_LAST_WRITE = 0x10


@lru_cache(maxsize=1)
def _change_notifications():
    try:
        kernel = ctypes.WinDLL("kernel32.dll", winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        watch = kernel.FindFirstChangeNotificationW
        rearm = kernel.FindNextChangeNotification
        wait = kernel.WaitForSingleObject
        close = kernel.FindCloseChangeNotification
    except (AttributeError, OSError):
        return None
    watch.argtypes = (ctypes.c_wchar_p, ctypes.c_int, ctypes.c_uint32)
    watch.restype = ctypes.c_void_p
    rearm.argtypes = (ctypes.c_void_p,)
    rearm.restype = ctypes.c_int
    wait.argtypes = (ctypes.c_void_p, ctypes.c_uint32)
    wait.restype = ctypes.c_uint32
    close.argtypes = (ctypes.c_void_p,)
    close.restype = ctypes.c_int
    return watch, rearm, wait, close


def watch_names(root):
    return _watch(root, _FILE_NOTIFY_CHANGE_FILE_NAME | _FILE_NOTIFY_CHANGE_DIR_NAME)


def watch_writes(root):
    return _watch(root, _FILE_NOTIFY_CHANGE_SIZE | _FILE_NOTIFY_CHANGE_LAST_WRITE)


def _watch(root, flags):
    api = _change_notifications()
    if api is None:
        return None
    watch, rearm, wait, close = api
    handle = watch(str(root), True, flags)
    if not handle or handle == ctypes.c_void_p(-1).value:
        return None

    active = True

    def unchanged():
        nonlocal active
        if not active:
            return False
        state = wait(handle, 0)
        if state == _WAIT_TIMEOUT:
            return True
        # Rearm before the caller rechecks the files so later writes stay visible.
        active = state == 0 and bool(rearm(handle))
        return False

    weakref.finalize(unchanged, close, handle)
    return unchanged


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
