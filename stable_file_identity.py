"""Consistent file metadata snapshots for guarded readers and exports.

Windows path and fd snapshots both use GetFileInformationByHandleEx. Python
st_ctime on a path may be creation time while fstat returns NT ChangeTime.
No fallback that drops ChangeTime or merely compares a creation timestamp.
Existing lexical/ancestor checks remain required; not a hostile-directory
security boundary. Only ordinary, local, non-placeholder files are accepted.
"""
import os
import stat
import sys

UNSAFE = 0x400 | 0x1000 | 0x40000 | 0x400000

if os.name == "nt":
    import ctypes as C
    from ctypes import wintypes as W
    import msvcrt

    class _Basic(C.Structure):
        _fields_ = [(n, C.c_int64) for n in
                    ("CreationTime", "LastAccessTime", "LastWriteTime", "ChangeTime")] + [
                        ("FileAttributes", W.DWORD)]
    class _Standard(C.Structure):
        _fields_ = [("AllocationSize", C.c_int64), ("EndOfFile", C.c_int64),
                    ("NumberOfLinks", W.DWORD), ("DeletePending", C.c_ubyte),
                    ("Directory", C.c_ubyte)]
    class _Id(C.Structure):
        _fields_ = [("VolumeSerialNumber", C.c_uint64), ("FileId", C.c_ubyte * 16)]

    class _LegacyInfo(C.Structure):
        _fields_ = [("dwFileAttributes", W.DWORD), ("ftCreationTime", W.FILETIME),
                    ("ftLastAccessTime", W.FILETIME), ("ftLastWriteTime", W.FILETIME),
                    ("dwVolumeSerialNumber", W.DWORD), ("nFileSizeHigh", W.DWORD),
                    ("nFileSizeLow", W.DWORD), ("nNumberOfLinks", W.DWORD),
                    ("nFileIndexHigh", W.DWORD), ("nFileIndexLow", W.DWORD)]

    _kernel = C.WinDLL("kernel32", use_last_error=True)
    _get_legacy = _kernel.GetFileInformationByHandle
    _get_legacy.argtypes = [W.HANDLE, C.POINTER(_LegacyInfo)]
    _get_legacy.restype = W.BOOL
    _get = _kernel.GetFileInformationByHandleEx
    _get.argtypes = [W.HANDLE, C.c_int, C.c_void_p, W.DWORD]
    _get.restype = W.BOOL
    _create = _kernel.CreateFileW
    _create.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, C.c_void_p, W.DWORD, W.DWORD, W.HANDLE]
    _create.restype = W.HANDLE
    _close = _kernel.CloseHandle
    _close.argtypes = [W.HANDLE]
    _close.restype = W.BOOL
    _type = _kernel.GetFileType
    _type.argtypes = [W.HANDLE]
    _type.restype = W.DWORD
    _bad_handle = C.c_void_p(-1).value

    def _query(handle, info_class, cls):
        value = cls()
        if not _get(handle, info_class, C.byref(value), C.sizeof(value)):
            raise C.WinError(C.get_last_error())
        return value

    def _identity_matches(handle, observed, ids):
        """Corroborate old CPython stat representation without losing full ID.

        CPython <3.12 may report legacy 32-bit volume serial/64-bit file index.
        A mismatch is allowed ONLY when a second native API on the SAME handle
        independently supplies those exact legacy values and they agree with the
        full FileIdInfo. A truncated serial alone is never sufficient. ReFS or
        unsupported representations that disagree fail closed.
        """
        fid = int.from_bytes(bytes(ids.FileId), "little")
        volume = int(ids.VolumeSerialNumber)
        if not fid or not volume or not observed.st_ino or not observed.st_dev:
            return False
        if volume == observed.st_dev and fid == observed.st_ino:
            return True
        if sys.implementation.name != "cpython" or sys.version_info >= (3, 12):
            return False
        legacy = _LegacyInfo()
        if not _get_legacy(handle, C.byref(legacy)):
            return False
        index = (int(legacy.nFileIndexHigh) << 32) | int(legacy.nFileIndexLow)
        serial = int(legacy.dwVolumeSerialNumber)
        return bool(serial and index and serial == observed.st_dev and
                    index == observed.st_ino and fid == index and (volume & 0xffffffff) == serial)

    def directory_identity(path, observed):
        """Pin a directory's FULL native identity after observed-stat proof."""
        h = _create(os.fspath(path), 0x80, 7, None, 3,
                    0x00200000 | 0x00100000 | 0x02000000, None)
        if h is None or h == _bad_handle:
            raise C.WinError(C.get_last_error())
        try:
            ids = _query(h, 18, _Id)
            basic = _query(h, 0, _Basic)
            standard = _query(h, 1, _Standard)
            if (_type(h) != 1 or basic.FileAttributes & UNSAFE or standard.DeletePending
                    or not standard.Directory or not stat.S_ISDIR(observed.st_mode)
                    or getattr(observed, "st_file_attributes", 0) & UNSAFE
                    or not _identity_matches(h, observed, ids)):
                raise OSError("Unverified native directory identity")
            return int(ids.VolumeSerialNumber), int.from_bytes(bytes(ids.FileId), "little")
        finally:
            _close(h)

    def _windows_snapshot(handle, observed):
        if _type(handle) != 1:
            raise OSError("Not a disk file")
        identity = _query(handle, 18, _Id)
        basic = _query(handle, 0, _Basic)
        standard = _query(handle, 1, _Standard)
        # Detect concurrent changes during the multi-query snapshot itself.
        basic2 = _query(handle, 0, _Basic)
        standard2 = _query(handle, 1, _Standard)
        def material(b, s):
            return (b.CreationTime, b.LastWriteTime, b.ChangeTime,
                    b.FileAttributes, s.EndOfFile, s.NumberOfLinks,
                    s.DeletePending, s.Directory)
        fields = material(basic, standard)
        if fields != material(basic2, standard2):
            raise OSError("File metadata changed during snapshot")
        fid = bytes(identity.FileId)
        if (not any(fid) or not identity.VolumeSerialNumber
                or basic.FileAttributes & UNSAFE or standard.DeletePending
                or standard.Directory or standard.NumberOfLinks != 1
                or standard.EndOfFile < 0 or not stat.S_ISREG(observed.st_mode)
                or observed.st_nlink != standard.NumberOfLinks
                or observed.st_size != standard.EndOfFile
                or not _identity_matches(handle, observed, identity)
                or (basic.LastWriteTime - 116444736000000000) * 100 != observed.st_mtime_ns):
            raise OSError("Unverified or changed file metadata")
        return (identity.VolumeSerialNumber, fid, *fields)

    def path_snapshot(path, observed):
        # FILE_READ_ATTRIBUTES; share read/write/delete; OPEN_EXISTING.
        # OPEN_REPARSE_POINT + OPEN_NO_RECALL + BACKUP_SEMANTICS.
        handle = _create(os.fspath(path), 0x80, 7, None, 3,
                         0x00200000 | 0x00100000 | 0x02000000, None)
        if handle is None or handle == _bad_handle:
            raise C.WinError(C.get_last_error())
        try:
            return _windows_snapshot(handle, observed)
        finally:
            _close(handle)

    def fd_snapshot(fd, observed):
        return _windows_snapshot(msvcrt.get_osfhandle(fd), observed)

    def open_read(path, flags):
        # Read on the explicit no-reparse/no-recall handle. Deny simultaneous
        # writers/deleters. Ownership transfers to the CRT fd on success.
        handle = _create(os.fspath(path), 0x80000000, 1, None, 3,
                         0x00200000 | 0x00100000, None)
        if handle is None or handle == _bad_handle:
            raise C.WinError(C.get_last_error())
        try:
            return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            _close(handle)
            raise

else:
    def directory_identity(path, observed):
        return observed.st_dev, observed.st_ino

    def _posix_snapshot(observed):
        return (observed.st_dev, observed.st_ino, observed.st_mode,
                observed.st_nlink, observed.st_size, observed.st_mtime_ns,
                observed.st_ctime_ns)

    def path_snapshot(path, observed):
        return _posix_snapshot(observed)

    def fd_snapshot(fd, observed):
        return _posix_snapshot(observed)

    def open_read(path, flags):
        return os.open(path, flags)
