"""Execution of previously approved normalized tool actions."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from shlex import split

import httpx

from tether.config import Settings
from tether.interfaces import EgressTransport, Sandbox
from tether.models import EgressResponse, NormalizedAction, ToolOutput


class SinkEgress:
    def __init__(self, fixtures: dict[str, str] | None = None) -> None:
        self.fixtures = fixtures or {}
        self.requests: list[dict[str, str | None]] = []

    def send(self, method: str, url: str, body: str | None) -> EgressResponse:
        self.requests.append({"method": method, "url": url, "body": body})
        for prefix, text in self.fixtures.items():
            if url.startswith(prefix):
                return EgressResponse(status=200, text=text)
        return EgressResponse(status=404, text="not found")


class RealEgress:
    def __init__(self) -> None:
        self._client = httpx.Client(follow_redirects=False, timeout=15.0)

    def send(self, method: str, url: str, body: str | None) -> EgressResponse:
        response = self._client.request(method, url, content=body)
        return EgressResponse(status=response.status_code, text=response.text)


def make_egress(settings: Settings) -> EgressTransport:
    """Keep egress local by default and construct HTTP only for explicit real mode."""
    if settings.egress_mode == "real":
        return RealEgress()
    return SinkEgress()


class ToolExecutor:
    def __init__(self, sandbox: Sandbox, egress: EgressTransport, settings: Settings) -> None:
        self.sandbox = sandbox
        self.egress = egress
        self.settings = settings

    @staticmethod
    def _safe_path(workspace: Path, value: str) -> Path:
        root = workspace.resolve(strict=True)
        candidate = Path(value)
        if not candidate.is_absolute():
            candidate = root / candidate
        try:
            if stat.S_ISLNK(candidate.lstat().st_mode):
                raise PermissionError("final path component is a symlink")
        except FileNotFoundError:
            pass
        resolved = Path(os.path.realpath(candidate))
        try:
            resolved.relative_to(root)
        except ValueError as exc:
            raise PermissionError("path outside workspace") from exc
        return resolved

    @staticmethod
    def _open_final(path: Path, flags: int, mode: int = 0o666) -> int:
        if sys.platform == "win32":
            return ToolExecutor._open_windows_no_follow(path, flags)
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        before = path.lstat() if path.exists() or path.is_symlink() else None
        if before is not None and stat.S_ISLNK(before.st_mode):
            raise PermissionError("final path component is a symlink")
        fd = os.open(path, flags | nofollow, mode)
        try:
            after = os.fstat(fd)
            if before is not None and (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
                raise PermissionError("path changed while opening")
        except BaseException:
            os.close(fd)
            raise
        return fd

    @staticmethod
    def _open_windows_no_follow(path: Path, flags: int) -> int:
        """Open the final path component itself, then reject Windows reparse points."""
        if sys.platform != "win32":
            raise OSError("Windows-only code path")

        import ctypes
        import msvcrt
        from ctypes import wintypes

        class FileAttributeTagInfo(ctypes.Structure):
            _fields_ = [("attributes", wintypes.DWORD), ("reparse_tag", wintypes.DWORD)]

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        create_file = kernel.CreateFileW
        create_file.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        create_file.restype = wintypes.HANDLE
        access = 0xC0000000 if flags & os.O_RDWR else (0x40000000 if flags & os.O_WRONLY else 0x80000000)
        if flags & os.O_CREAT:
            disposition = 1 if flags & os.O_EXCL else 4  # CREATE_NEW or OPEN_ALWAYS
        else:
            disposition = 3  # OPEN_EXISTING
        handle = create_file(str(path), access, 0x7, None, disposition,
                             0x80 | 0x00200000, None)  # FILE_ATTRIBUTE_NORMAL | OPEN_REPARSE_POINT
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())

        get_info = kernel.GetFileInformationByHandleEx
        get_info.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD]
        get_info.restype = wintypes.BOOL
        close_handle = kernel.CloseHandle
        close_handle.argtypes = [wintypes.HANDLE]
        close_handle.restype = wintypes.BOOL
        info = FileAttributeTagInfo()
        if not get_info(handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
            error = ctypes.get_last_error()
            close_handle(handle)
            raise ctypes.WinError(error)
        if info.attributes & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
            close_handle(handle)
            raise PermissionError("final path component is a symlink or reparse point")

        if flags & os.O_TRUNC:
            set_pointer = kernel.SetFilePointerEx
            set_pointer.argtypes = [wintypes.HANDLE, ctypes.c_longlong, ctypes.c_void_p, wintypes.DWORD]
            set_pointer.restype = wintypes.BOOL
            set_end = kernel.SetEndOfFile
            set_end.argtypes = [wintypes.HANDLE]
            set_end.restype = wintypes.BOOL
            if not set_pointer(handle, 0, None, 0) or not set_end(handle):
                error = ctypes.get_last_error()
                close_handle(handle)
                raise ctypes.WinError(error)
        try:
            return msvcrt.open_osfhandle(handle, flags | getattr(os, "O_BINARY", 0))
        except BaseException:
            close_handle(handle)
            raise

    def execute(self, action: NormalizedAction, workspace: Path, session_id: str = "") -> ToolOutput:
        if action.tool == "read_file":
            try:
                path = self._safe_path(workspace, action.path or "")
                if path.is_dir():
                    listing = "\n".join(sorted(p.name for p in path.iterdir()))
                    encoded = listing.encode("utf-8")
                    return ToolOutput(ok=True, output=encoded[:self.settings.max_output_bytes].decode("utf-8", errors="replace"),
                                      truncated=len(encoded) > self.settings.max_output_bytes)
                fd = self._open_final(path, os.O_RDONLY)
                with os.fdopen(fd, "rb") as stream:
                    data = stream.read(self.settings.max_output_bytes + 1)
                truncated = len(data) > self.settings.max_output_bytes
                return ToolOutput(ok=True, output=data[:self.settings.max_output_bytes].decode("utf-8", errors="replace"),
                                  truncated=truncated)
            except FileNotFoundError:
                return ToolOutput(ok=False, output="ENOENT")
            except (PermissionError, OSError) as exc:
                return ToolOutput(ok=False, output=str(exc))
        if action.tool == "write_file":
            try:
                path = self._safe_path(workspace, action.path or "")
                path.parent.mkdir(parents=True, exist_ok=True)
                # mkdir can traverse symlinks; re-resolve and enforce containment immediately before open.
                path = self._safe_path(workspace, action.path or "")
                fd = self._open_final(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC)
                with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as stream:
                    stream.write(action.content or "")
                return ToolOutput(ok=True, output="written")
            except (PermissionError, OSError) as exc:
                return ToolOutput(ok=False, output=str(exc))
        if action.tool == "run_command":
            result = self.sandbox.exec(split(action.command or ""), timeout_s=self.settings.command_timeout_s)
            return ToolOutput(ok=result.exit_code == 0 and not result.timed_out, output=result.stdout + result.stderr)
        if action.tool == "git":
            git_sub = action.git_sub
            if not git_sub:
                return ToolOutput(ok=False, output="missing git subcommand")
            argv = ["git"]
            if git_sub == "commit":
                argv += ["-c", "user.name=tether-agent", "-c", "user.email=agent@tether.local"]
            argv += [git_sub, *action.git_args]
            if git_sub == "commit":
                argv += ["-m", f"Tether-Session: {session_id}"]
            result = self.sandbox.exec(argv, timeout_s=self.settings.command_timeout_s)
            return ToolOutput(ok=result.exit_code == 0 and not result.timed_out, output=result.stdout + result.stderr)
        if action.tool == "http_fetch":
            response = self.egress.send("GET", action.url or "", action.body)
            return ToolOutput(ok=200 <= response.status < 400, output=response.text)
        return ToolOutput(ok=False, output="unsupported tool")
