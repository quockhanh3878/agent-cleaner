"""Pin an explicit selected directory and keep reports outside its scope."""
from dataclasses import dataclass
import stat
from pathlib import Path
from scanner import (ScanError, canonicalize_validated_path, validate_path,
                     private_path_denied, selected_root_denied, _is_link)
from stable_file_identity import directory_identity

@dataclass(frozen=True)
class DirectoryScope:
    path: Path
    device: int
    inode: int
    native_device: int | None = None
    native_inode: int | None = None
    app: str | None = None

    @classmethod
    def capture(cls, path, *, app=None):
        root = canonicalize_validated_path(validate_path(path))
        denied = selected_root_denied(root,app) if app is not None else private_path_denied(root)
        if denied:
            raise ScanError("Protected directory scope; no native handle opened.")
        st = root.lstat()
        if not st.st_dev or not st.st_ino:
            raise ScanError("Không xác định được thư mục đã chọn.")
        native_device, native_inode = directory_identity(root, st)
        after = root.lstat()
        if (_is_link(after) or not stat.S_ISDIR(after.st_mode) or
                (after.st_dev, after.st_ino) != (st.st_dev, st.st_ino)):
            raise ScanError("Directory identity changed during native pin.")
        return cls(root, st.st_dev, st.st_ino, native_device, native_inode, app)

    def verify(self):
        current = DirectoryScope.capture(self.path, app=self.app)
        if (current.device, current.inode, current.native_device, current.native_inode) != (
                self.device, self.inode, self.native_device, self.native_inode):
            raise ScanError("Thư mục đã đổi định danh; cần quét lại.")
        return current.path

    def assert_export_outside(self, parent):
        root = self.verify()
        p = canonicalize_validated_path(validate_path(parent))
        # Compare both lexical containment and actual existing ancestors.
        # All paths have already passed reparse/drive checks.
        for q in (p, *p.parents):
            st = q.lstat()
            if q == root or (st.st_dev, st.st_ino) == (self.device, self.inode):
                raise ScanError("Chọn nơi xuất báo cáo bên ngoài thư mục vừa khảo sát.")
