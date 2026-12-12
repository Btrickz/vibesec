"""Handle-anchored local file access. No filesystem sandbox is implied."""

import os
import stat
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path


def unsafe(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def identity(info: os.stat_result) -> tuple[int, int]:
    if not info.st_ino:
        raise OSError("File identity unavailable")
    return info.st_dev, info.st_ino


def relative(root: Path, path: Path) -> Path:
    value = path.absolute().relative_to(root)
    if not value.parts or any(
        part in {".", ".."} or ":" in part or "\\" in part for part in value.parts
    ):
        raise ValueError("Invalid local path")
    return value


@contextmanager
def windows_handle(path: Path, *, directory: bool) -> Iterator[int]:
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    create.restype = wintypes.HANDLE
    close = kernel.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    final = kernel.GetFinalPathNameByHandleW
    final.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    final.restype = wintypes.DWORD
    # Deny directory deletion/renaming. Deny writes/deletion to an opened source file.
    handle = create(
        str(path),
        0x80 if directory else 0x80000000,
        3 if directory else 1,
        None,
        3,
        0x02200000,
        None,
    )
    if handle == wintypes.HANDLE(-1).value:
        raise OSError("Local handle unavailable")
    try:
        buffer = ctypes.create_unicode_buffer(32768)
        count = final(handle, buffer, len(buffer), 0)
        if (
            not count
            or count >= len(buffer)
            or os.path.normcase(buffer.value) != os.path.normcase("\\\\?\\" + str(path))
        ):
            raise OSError("Local handle location mismatch")
        if unsafe(path.lstat()):
            raise OSError("Unsupported local link")
        yield handle
    finally:
        close(handle)


@contextmanager
def directory(root: Path, subpath: Path = Path(), *, create: bool = False) -> Iterator[int | None]:
    """Hold the root and every traversed directory until the caller finishes I/O."""
    if not root.is_absolute() or root.resolve(strict=True) != root or unsafe(root.lstat()):
        raise OSError("Unsafe root")
    if subpath.is_absolute() or ".." in subpath.parts:
        raise ValueError("Invalid directory path")
    with ExitStack() as stack:
        current = root
        descriptor = None
        for part in (None, *subpath.parts):
            if part is not None:
                current = current / part
                if create:
                    try:
                        if os.name == "nt":
                            current.mkdir(mode=0o700)
                        else:
                            os.mkdir(part, mode=0o700, dir_fd=descriptor)
                    except FileExistsError:
                        pass
            before = current.lstat()
            if unsafe(before) or not stat.S_ISDIR(before.st_mode):
                raise OSError("Unsafe directory")
            if os.name == "nt":
                stack.enter_context(windows_handle(current, directory=True))
            else:
                opened = os.open(
                    str(root) if part is None else part,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=descriptor,
                )
                stack.callback(os.close, opened)
                if identity(os.fstat(opened)) != identity(before):
                    raise OSError("Directory changed")
                descriptor = opened
        yield descriptor


def read_verified(root: Path, path: Path, limit: int) -> bytes:
    value = relative(root, path)
    before = path.lstat()
    if unsafe(before) or not stat.S_ISREG(before.st_mode):
        raise OSError("Unsafe source file")
    with directory(root, value.parent) as parent:
        if os.name == "nt":
            import msvcrt

            with windows_handle(path, directory=False) as handle:
                # Duplicate ownership so closing the CRT fd does not close our pinned handle.
                import ctypes
                from ctypes import wintypes

                kernel = ctypes.WinDLL("kernel32", use_last_error=True)
                duplicate = kernel.DuplicateHandle
                duplicate.argtypes = [
                    wintypes.HANDLE,
                    wintypes.HANDLE,
                    wintypes.HANDLE,
                    ctypes.POINTER(wintypes.HANDLE),
                    wintypes.DWORD,
                    wintypes.BOOL,
                    wintypes.DWORD,
                ]
                process = kernel.GetCurrentProcess
                process.restype = wintypes.HANDLE
                copied = wintypes.HANDLE()
                if not duplicate(process(), handle, process(), ctypes.byref(copied), 0, False, 2):
                    raise OSError("Local handle unavailable")
                descriptor = msvcrt.open_osfhandle(copied.value, os.O_RDONLY | os.O_BINARY)
                with os.fdopen(descriptor, "rb") as stream:
                    return _read(stream.fileno(), before, limit)
        else:
            descriptor = os.open(
                value.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent
            )
            try:
                return _read(descriptor, before, limit)
            finally:
                os.close(descriptor)


def _read(descriptor: int, before: os.stat_result, limit: int) -> bytes:
    opened = os.fstat(descriptor)
    if not stat.S_ISREG(opened.st_mode) or identity(opened) != identity(before):
        raise OSError("Source identity changed")
    if opened.st_size > limit:
        raise OverflowError("Source size limit")
    data = bytearray()
    while len(data) <= limit:
        chunk = os.read(descriptor, min(65536, limit + 1 - len(data)))
        if not chunk:
            break
        data.extend(chunk)
    after = os.fstat(descriptor)
    if (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) != (
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    ):
        raise OSError("Source changed during read")
    return bytes(data)


def write_verified(root: Path, path: Path, data: bytes) -> None:
    value = relative(root, path)
    with directory(root, value.parent, create=True) as parent:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        if os.name == "nt":
            descriptor = os.open(path, flags, 0o600)
        else:
            descriptor = os.open(value.name, flags | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
