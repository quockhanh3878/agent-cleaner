"""Read a bounded ordinary local file without following the final reparse point.
User-space ancestor validation is best effort, not a hostile-directory sandbox.
"""
from pathlib import Path
import os
import stat
from scanner import validate_path, ScanError, _is_link
from stable_file_identity import path_snapshot, fd_snapshot, open_read

def read_regular(path, limit):
    p=validate_path(path, directory=False)
    before=p.lstat()
    if (_is_link(before) or not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1 or not before.st_dev or not before.st_ino
            or not 0 <= before.st_size <= limit):
        raise ScanError("File is not a bounded ordinary single-link file.")
    expected=path_snapshot(p,before)
    flags=os.O_RDONLY | getattr(os,"O_BINARY",0) | getattr(os,"O_NONBLOCK",0) | getattr(os,"O_NOFOLLOW",0)
    fd=open_read(p,flags)
    try:
        opened=os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink!=1
                or fd_snapshot(fd,opened)!=expected):
            raise ScanError("File identity changed before read.")
        chunks=[]; remaining=limit+1
        while remaining:
            chunk=os.read(fd,min(65536,remaining))
            if not chunk:break
            chunks.append(chunk);remaining-=len(chunk)
        raw=b"".join(chunks)
        if len(raw)>limit or len(raw)!=before.st_size:
            raise ScanError("File size changed or exceeded its limit.")
        validate_path(p,directory=False)
        if fd_snapshot(fd,os.fstat(fd))!=expected or path_snapshot(p,p.lstat())!=expected:
            raise ScanError("File identity changed during read.")
        return raw
    finally:os.close(fd)
