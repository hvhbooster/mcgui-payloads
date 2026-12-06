"""System Loader — full Python port of the C# WinForms loader.

Standard library only. Windows x64. Running with no arguments opens the window;
--list prints detected games; --pid N starts with that process selected.
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wt
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import tkinter as tk
import tkinter.ttk as ttk
import urllib.request
import uuid
import zipfile
from ctypes import POINTER, byref, c_char_p, c_size_t, c_uint32, c_uint64, c_void_p
from pathlib import Path

# --- Win32 -------------------------------------------------------------------

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
u32 = ctypes.WinDLL("user32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)

PROCESS_ALL_ACCESS = 2035711
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_ACCESS_CLEANUP = 0x100410
MEM_COMMIT_RESERVE = 0x3000
PAGE_READWRITE = 4
MEM_RELEASE = 0x8000
MEM_FREE = 0x10000
WAIT_TIMEOUT = 258
GW_OWNER = 4
MAX_PATH = 260

ENUMProc = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)


class FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wt.DWORD), ("dwHighDateTime", wt.DWORD)]


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", c_void_p),
        ("AllocationBase", c_void_p),
        ("AllocationProtect", wt.DWORD),
        ("PartitionId", wt.WORD),
        ("RegionSize", c_size_t),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
    ]


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD),
        ("th32ModuleID", wt.DWORD),
        ("th32ProcessID", wt.DWORD),
        ("GlblcntUsage", wt.DWORD),
        ("ProccntUsage", wt.DWORD),
        ("modBaseAddr", c_void_p),
        ("modBaseSize", wt.DWORD),
        ("hModule", wt.HMODULE),
        ("szModule", wt.WCHAR * 256),
        ("szExePath", wt.WCHAR * 260),
    ]


class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", wt.DWORD),
        ("PageFaultCount", wt.DWORD),
        ("PeakWorkingSetSize", c_size_t),
        ("WorkingSetSize", c_size_t),
        ("QuotaPeakPagedPoolUsage", c_size_t),
        ("QuotaPagedPoolUsage", c_size_t),
        ("QuotaPeakNonPagedPoolUsage", c_size_t),
        ("QuotaNonPagedPoolUsage", c_size_t),
        ("PagefileUsage", c_size_t),
        ("PeakPagefileUsage", c_size_t),
    ]


def bind_apis() -> None:
    k32.OpenProcess.restype = wt.HANDLE
    k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    k32.CloseHandle.argtypes = [wt.HANDLE]
    k32.GetExitCodeProcess.argtypes = [wt.HANDLE, POINTER(wt.DWORD)]
    k32.GetProcessTimes.argtypes = [wt.HANDLE] + [POINTER(FILETIME)] * 4
    k32.QueryFullProcessImageNameW.restype = wt.BOOL
    k32.QueryFullProcessImageNameW.argtypes = [wt.HANDLE, wt.DWORD, wt.LPWSTR, POINTER(wt.DWORD)]
    k32.VirtualAllocEx.restype = c_void_p
    k32.VirtualAllocEx.argtypes = [wt.HANDLE, c_void_p, c_size_t, wt.DWORD, wt.DWORD]
    k32.VirtualFreeEx.argtypes = [wt.HANDLE, c_void_p, c_size_t, wt.DWORD]
    k32.WriteProcessMemory.argtypes = [wt.HANDLE, c_void_p, c_void_p, c_size_t, POINTER(c_size_t)]
    k32.CreateRemoteThread.restype = wt.HANDLE
    k32.CreateRemoteThread.argtypes = [wt.HANDLE, c_void_p, wt.DWORD, c_void_p, c_void_p, wt.DWORD, POINTER(wt.DWORD)]
    k32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
    k32.GetExitCodeThread.argtypes = [wt.HANDLE, POINTER(wt.DWORD)]
    k32.GetModuleHandleW.restype = wt.HMODULE
    k32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
    k32.GetProcAddress.restype = c_void_p
    k32.GetProcAddress.argtypes = [wt.HMODULE, c_char_p]
    k32.IsWow64Process2.argtypes = [wt.HANDLE, POINTER(wt.USHORT), POINTER(wt.USHORT)]
    k32.VirtualQueryEx.restype = c_size_t
    k32.VirtualQueryEx.argtypes = [wt.HANDLE, c_void_p, POINTER(MEMORY_BASIC_INFORMATION), c_size_t]
    u32.EnumWindows.argtypes = [ENUMProc, wt.LPARAM]
    u32.IsWindowVisible.argtypes = [wt.HWND]
    u32.GetWindow.argtypes = [wt.HWND, wt.UINT]
    u32.GetWindow.restype = wt.HWND
    u32.GetClassNameW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
    u32.GetWindowTextW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
    u32.GetWindowThreadProcessId.argtypes = [wt.HWND, POINTER(wt.DWORD)]
    psapi.GetProcessMemoryInfo.argtypes = [wt.HANDLE, POINTER(PROCESS_MEMORY_COUNTERS), wt.DWORD]
    k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
    k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
    k32.Module32FirstW.argtypes = [wt.HANDLE, POINTER(MODULEENTRY32W)]
    k32.Module32NextW.argtypes = [wt.HANDLE, POINTER(MODULEENTRY32W)]


bind_apis()

BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
SESSION_DIR = Path(tempfile.gettempdir()) / ("msedge_cache_" + uuid.uuid4().hex[:8])
VERSION_RE = re.compile(r"Minecraft\*?\s*(\d+\.\d+(?:\.\d+)?)")
GLFW_CLASS = "GLFW30"
JAVA_NAMES = ("java.exe", "javaw.exe")

DEPENDENCIES = (
    "glfw.dll",
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "msvcp140.dll",
    "msvcp140_2.dll",
    "msvcp140_atomic_wait.dll",
)
CLIENT_DLL = "systemdlc.offline.dll"

EXPECTED_HASHES = {
    "glfw.dll": {"AFFA7E54EB0DEDCE4A5721C327C1A16035EDBBD039CD402E08107D6D2D55EB1A"},
    "vcruntime140.dll": {"D1F4225DF2CD877DBF130D5668A021DCE3F94118455FF5EC952061C30AFC9CE7"},
    "vcruntime140_1.dll": {"A7146C08F89FE5B04541AB507CDB59FF7B44534D4BA3C668A426C6450A03434E"},
    "msvcp140.dll": {"7C26614E1D733892C2DEAC7E245CE115504B1D80592DD0A01B08E3E5A55F89CA"},
    "msvcp140_2.dll": {"D50D7883F20D1DC6191768D3746F52DD9CAC89C346FFAED5BE1F110C2F34A838"},
    "msvcp140_atomic_wait.dll": {"3D0CBFAA1BF3EECF5A3F4491D2960EE803CB994F30292C6ADC4A07C498F60E2B"},
    "systemdlc.offline.dll": {"8830A03B832CBC8CE76F781675564D4546723216504B268041658FEC7C84C1D3"},
    "systemloader.offline.dll": {"CFDE6860B07A61FA2B44FC3CC2037A0F85F49FBD1094A23A301C782C6BC26268"},
    "SysMap.dll": {"7700C6255D714F6EB9D9EFC056D2318346FE48B6AB504DE48CCECD81F35F5965"},
    "CleanerCore.dll": {"28B572EB133E478FFACDD7004A5EB33669781B069A71441EE05B1239808D3277"},
}

RELEASE_URL = os.environ.get(
    "INSQUAD_RELEASE_URL",
    "https://github.com/hvhbooster/mcgui-payloads/releases/latest/download",
).strip()
# Optional packed payloads for a single-file build: {name: base64-of-file}.
EMBEDDED: dict[str, str] = {}


def log(msg: str) -> None:
    print("[system] " + msg, flush=True)


def file_time_ticks(ft: FILETIME) -> int:
    return (ft.dwHighDateTime << 32) | ft.dwLowDateTime


def process_start_ticks(pid: int) -> int | None:
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        a, b, c, d = FILETIME(), FILETIME(), FILETIME(), FILETIME()
        if not k32.GetProcessTimes(h, byref(a), byref(b), byref(c), byref(d)):
            return None
        return file_time_ticks(a)
    finally:
        k32.CloseHandle(h)


def process_alive(pid: int, start_ticks: int) -> bool:
    # WaitForSingleObject needs SYNCHRONIZE, which QUERY_LIMITED_INFORMATION
    # does not grant. GetExitCodeProcess works with the restricted handle.
    if process_start_ticks(pid) != start_ticks:
        return False
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return False
    try:
        code = wt.DWORD()
        if not k32.GetExitCodeProcess(h, byref(code)):
            return False
        return code.value == 259
    finally:
        k32.CloseHandle(h)


def module_base(pid: int, name: str) -> int:
    snap = k32.CreateToolhelp32Snapshot(0x18, pid)
    if not snap or snap == ctypes.c_void_p(-1).value:
        return 0
    try:
        entry = MODULEENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        if not k32.Module32FirstW(snap, ctypes.byref(entry)):
            return 0
        while True:
            if entry.szModule.lower() == name.lower():
                return entry.modBaseAddr or 0
            if not k32.Module32NextW(snap, ctypes.byref(entry)):
                return 0
    finally:
        k32.CloseHandle(snap)


def image_name(pid: int) -> str:
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return ""
    try:
        size = wt.DWORD(MAX_PATH * 4)
        buf = ctypes.create_unicode_buffer(size.value)
        if not k32.QueryFullProcessImageNameW(h, 0, buf, byref(size)):
            return ""
        return os.path.basename(buf.value).lower()
    finally:
        k32.CloseHandle(h)


def working_set_mib(pid: int) -> int:
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return 0
    try:
        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(counters)
        if psapi.GetProcessMemoryInfo(h, byref(counters), counters.cb):
            return counters.WorkingSetSize // 1048576
        return 0
    finally:
        k32.CloseHandle(h)


class Game:
    __slots__ = ("pid", "hwnd", "title", "version", "name", "start_ticks", "memory_mib")

    def __init__(self, pid, hwnd, title, version, name, start_ticks, memory_mib):
        self.pid = pid
        self.hwnd = hwnd
        self.title = title
        self.version = version
        self.name = name
        self.start_ticks = start_ticks
        self.memory_mib = memory_mib

    def __str__(self):
        return f"{self.name} [{self.pid}] {self.version} - {self.title[:40]}"


def find_games() -> list[Game]:
    found: list[Game] = []

    @ENUMProc
    def visit(hwnd, _):
        if not u32.IsWindowVisible(hwnd) or u32.GetWindow(hwnd, GW_OWNER):
            return True
        cls = ctypes.create_unicode_buffer(128)
        u32.GetClassNameW(hwnd, cls, 128)
        if cls.value != GLFW_CLASS:
            return True
        pid = wt.DWORD()
        u32.GetWindowThreadProcessId(hwnd, byref(pid))
        name = image_name(pid.value)
        if name not in JAVA_NAMES:
            return True
        title = ctypes.create_unicode_buffer(512)
        u32.GetWindowTextW(hwnd, title, 512)
        if "Minecraft" not in title.value:
            return True
        match = VERSION_RE.search(title.value)
        version = match.group(1) if match else ""
        start = process_start_ticks(pid.value)
        if start is None:
            return True
        found.append(Game(pid.value, hwnd, title.value, version, name, start,
                          working_set_mib(pid.value)))
        return True

    u32.EnumWindows(visit, 0)
    found.sort(key=lambda g: g.memory_mib, reverse=True)
    return found


def verify_payload(name: str, path: Path) -> None:
    allowed = EXPECTED_HASHES.get(name)
    if not allowed:
        raise ValueError(f"no expected SHA256 for {name}")
    if path.stat().st_size == 0:
        raise ValueError(f"{name} is empty: {path}")
    digest = hashlib.sha256(path.read_bytes()).hexdigest().upper()
    if digest not in allowed:
        raise ValueError(f"{name} hash mismatch ({digest}); remove or restore the original file: {path}")


def extract_from_package(name: str, dest: Path) -> bool:
    candidates = [BASE_DIR / "SystemPackage", BASE_DIR / "data" / "SystemPackage"]
    for package in candidates:
        if not package.is_file():
            continue
        try:
            with zipfile.ZipFile(package) as archive:
                entry = next((e for e in archive.namelist()
                              if e.lower() == name.lower() or e.lower().endswith("/" + name.lower())), None)
                if entry is None:
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(archive.read(entry))
                return True
        except (zipfile.BadZipFile, OSError):
            continue
    if name in EMBEDDED:
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(base64.b64decode(EMBEDDED[name]))
        return True
    return False


def download_payload(name: str, dest: Path, logger=log) -> bool:
    if not RELEASE_URL:
        return False
    url = RELEASE_URL.rstrip("/") + "/" + urllib.parse.quote(name)
    dest.parent.mkdir(parents=True, exist_ok=True)
    temp = dest.with_name(dest.name + ".dl-" + uuid.uuid4().hex)
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
        with urllib.request.urlopen(request, timeout=30) as response, open(temp, "wb") as out:
            shutil.copyfileobj(response, out)
        dest.unlink(missing_ok=True)
        temp.replace(dest)
        logger("downloaded " + name + " from release")
        return True
    except Exception as exc:
        logger("download failed for " + name + ": " + str(exc))
        return False
    finally:
        temp.unlink(missing_ok=True)


def resolve_payload(name: str, logger=log) -> Path:
    candidates = [
        BASE_DIR / name,
        BASE_DIR / "data" / name,
        Path(os.path.expanduser("~")) / "Desktop" / "System_Loader" / "data" / name,
        SESSION_DIR / name,
    ]
    for candidate in candidates:
        if candidate.is_file():
            verify_payload(name, candidate)
            return candidate
    target = SESSION_DIR / name
    if download_payload(name, target, logger) and target.is_file():
        verify_payload(name, target)
        return target
    if extract_from_package(name, target):
        verify_payload(name, target)
        return target
    raise FileNotFoundError("payload not found: " + name)


def ensure_session_dir() -> None:
    SESSION_DIR.mkdir(parents=True, exist_ok=True)


def remote_load_library(handle: int, path: Path, logger=log) -> None:
    data = (str(path.resolve()) + chr(0)).encode("utf-16-le")
    memory = k32.VirtualAllocEx(handle, None, len(data), MEM_COMMIT_RESERVE, PAGE_READWRITE)
    if not memory:
        raise OSError(ctypes.get_last_error(), "VirtualAllocEx failed for " + path.name)
    thread = 0
    completed = False
    try:
        written = c_size_t(0)
        if not k32.WriteProcessMemory(handle, memory, data, len(data), byref(written)) or written.value != len(data):
            raise OSError(ctypes.get_last_error(), "WriteProcessMemory failed for " + path.name)
        local_kernel = k32.GetModuleHandleW("kernel32.dll")
        load_addr = k32.GetProcAddress(local_kernel, b"LoadLibraryW")
        if not load_addr:
            raise OSError(ctypes.get_last_error(), "LoadLibraryW not found")
        thread = k32.CreateRemoteThread(handle, None, 0, load_addr, memory, 0, None)
        if not thread:
            raise OSError(ctypes.get_last_error(), "CreateRemoteThread failed for " + path.name)
        wait = k32.WaitForSingleObject(thread, 15000)
        if wait == WAIT_TIMEOUT:
            raise TimeoutError("LoadLibraryW did not finish within 15s for " + path.name)
        if wait != 0:
            raise OSError(ctypes.get_last_error(), "WaitForSingleObject failed")
        completed = True
        code = wt.DWORD()
        if not k32.GetExitCodeThread(thread, byref(code)):
            raise OSError(ctypes.get_last_error(), "GetExitCodeThread failed")
        if code.value == 0:
            raise OSError("LoadLibraryW returned 0 for " + path.name)
    finally:
        if thread:
            k32.CloseHandle(thread)
        if not thread or completed:
            k32.VirtualFreeEx(handle, memory, 0, MEM_RELEASE)


class SysMap:
    OK = 0
    TIMEOUT = 15
    STATUS = (
        "ok", "bad argument", "process not opened", "image not read", "not a PE image",
        "wrong architecture", "memory not allocated", "relocations failed",
        "imports not resolved", "thread not started", "entry point returned FALSE",
        "stub not written", "export not found", "write to process failed",
        "no thread in process", "execution timeout",
    )

    def __init__(self):
        self.dll = None

    def ensure(self, logger=log) -> None:
        if self.dll is not None:
            return
        target = resolve_payload("SysMap.dll", logger)
        self.dll = ctypes.CDLL(str(target))
        self.dll.SysMap_Inject.argtypes = [ctypes.c_int, wt.LPCWSTR, POINTER(c_uint64)]
        self.dll.SysMap_Inject.restype = c_uint32
        self.dll.SysMap_Unload.argtypes = [ctypes.c_int, c_uint64, wt.LPCWSTR]
        self.dll.SysMap_Unload.restype = c_uint32
        self.dll.SysMap_CallExport.argtypes = [ctypes.c_int, c_uint64, wt.LPCWSTR, ctypes.c_char_p, c_uint32, POINTER(c_uint32)]
        self.dll.SysMap_CallExport.restype = c_uint32
        self.dll.SysMap_LastError.restype = c_uint32

    def describe(self, status: int, stage: str) -> str:
        name = self.STATUS[status] if status < len(self.STATUS) else "code " + str(status)
        error = self.dll.SysMap_LastError() if self.dll is not None else 0
        return stage + ": " + name + (" (Win32 " + str(error) + ")" if error else "")

    def inject(self, pid: int, path: Path) -> int:
        self.ensure()
        base = c_uint64(0)
        status = self.dll.SysMap_Inject(pid, str(path.resolve()), byref(base))
        if status != self.OK:
            raise OSError(status, self.describe(status, "inject"))
        return base.value

    def call_export(self, pid: int, base: int, path: Path, export: str, arg: int) -> tuple[int, int]:
        self.ensure()
        code = c_uint32(0)
        status = self.dll.SysMap_CallExport(pid, base, str(path.resolve()), export.encode("ascii"), arg, byref(code))
        return status, code.value

    def unload(self, pid: int, base: int, path: Path) -> None:
        self.ensure()
        status = self.dll.SysMap_Unload(pid, base, str(path.resolve()))
        if status != self.OK:
            raise OSError(status, self.describe(status, "unload"))


sysmap = SysMap()


class Injection:
    __slots__ = ("pid", "start_ticks", "base", "path", "version")

    def __init__(self, pid, start_ticks, base, path, version):
        self.pid = pid
        self.start_ticks = start_ticks
        self.base = base
        self.path = path
        self.version = version

    def belongs_to(self, game: Game) -> bool:
        return self.pid == game.pid and self.start_ticks == game.start_ticks


# Fixed reservations from the original loader, kept for parity.
LEGACY_RESERVATIONS = (
    (140726214066176, 536870912),
    (140725945630720, 268435456),
    (2147418112, 131072),
)


def inject_client(game: Game, logger=log, progress=lambda value: None, cancelled=lambda: False) -> Injection:
    if not game.version.startswith("26.2"):
        raise ValueError("only Minecraft 26.2 is supported, found: " + (game.version or "unknown"))
    ensure_session_dir()
    if not process_alive(game.pid, game.start_ticks):
        raise RuntimeError("selected process was replaced; refresh the list")
    handle = k32.OpenProcess(PROCESS_ALL_ACCESS, False, game.pid)
    if not handle:
        raise OSError(ctypes.get_last_error(), "cannot open game process")
    try:
        paths = [resolve_payload(name, logger) for name in DEPENDENCIES]
        if cancelled():
            raise InterruptedError("cancelled")
        payload = resolve_payload(CLIENT_DLL, logger)
        progress(15)
        for address, size in LEGACY_RESERVATIONS:
            k32.VirtualAllocEx(handle, c_void_p(address), size, MEM_COMMIT_RESERVE, PAGE_READWRITE)
        for index, path in enumerate(paths):
            if cancelled():
                raise InterruptedError("cancelled")
            remote_load_library(handle, path, logger)
            progress(20 + index * 10)
        if cancelled():
            raise InterruptedError("cancelled")
        progress(80)
        remote_load_library(handle, payload)
        base = module_base(game.pid, payload.name) or 0
        injection = Injection(game.pid, game.start_ticks, base, payload, game.version)
        logger("client mapped at 0x" + format(base, "X"))
        progress(100)
        try:
            run_cleaner(logger)
        except Exception as exc:
            logger("cleanup pass skipped: " + str(exc))
        return injection
    finally:
        k32.CloseHandle(handle)


def ensure_running(handle: int) -> None:
    status = k32.WaitForSingleObject(handle, 0)
    if status == 0xFFFFFFFF:
        raise OSError(ctypes.get_last_error(), "cannot check game state")
    if status != WAIT_TIMEOUT:
        raise RuntimeError("game process exited before cleanup finished")


def unload_client(injection: Injection, logger=log) -> None:
    if not process_alive(injection.pid, injection.start_ticks):
        raise RuntimeError("PID now belongs to another process; refresh the list")
    handle = k32.OpenProcess(PROCESS_ACCESS_CLEANUP, False, injection.pid)
    if not handle:
        raise OSError(ctypes.get_last_error(), "cannot open game process")
    try:
        ensure_running(handle)
        logger("calling offline_client_unload (up to 65s)")
        for attempt in range(6):
            status, code = sysmap.call_export(injection.pid, injection.base, injection.path,
                                              "offline_client_unload", injection.pid)
            if code in (21, 1460) and attempt < 5:
                logger("client shutdown not ready (" + str(code) + "), retrying in 2s")
                time.sleep(2)
                continue
            break
        if status == sysmap.OK and code != 0:
            raise OSError(code, "native shutdown returned " + str(code))
        if status not in (sysmap.OK, sysmap.TIMEOUT):
            raise OSError(status, sysmap.describe(status, "unload"))
        logger("client shutdown reported")
        ensure_running(handle)
        # Soft unload: the client's own export stops its render/worker threads and
        # restores hooks. The mapped region stays in the process until Minecraft
        # exits. Freeing it here while the game still references it crashes the game.
        logger("client stopped, memory 0x" + format(injection.base, "X") + " retained until game exit")
    finally:
        k32.CloseHandle(handle)


def run_cleaner(logger=log) -> None:
    target = resolve_payload("CleanerCore.dll", logger)
    lib = ctypes.CDLL(str(target))
    lib.Cleaner_Run.restype = None
    lib.Cleaner_Run()
    logger("trace cleanup pass completed")


def cleanup_session_temp(logger=log) -> None:
    try:
        if SESSION_DIR.exists():
            shutil.rmtree(SESSION_DIR, ignore_errors=True)
            logger("session temp folder removed")
    except Exception as exc:
        logger("temp cleanup warning: " + str(exc))


# --- Interface ----------------------------------------------------------------

DARK = {
    "bg": "#0B0B0B", "fg": "#F2F2F2", "muted": "#8A8A8A", "line": "#2A2A2A",
    "button": "#1B1B1B", "hover": "#2E2E2E", "bar": "#FFFFFF",
}
LIGHT = {
    "bg": "#F4F4F4", "fg": "#151515", "muted": "#666666", "line": "#CCCCCC",
    "button": "#E4E4E4", "hover": "#D6D6D6", "bar": "#151515",
}


class App(tk.Tk):
    def __init__(self, preselect_pid: int | None = None):
        super().__init__()
        self.theme = DARK
        self.geometry("420x340+360+220")
        self.overrideredirect(True)
        self.configure(bg=self.theme["line"])
        self.targets: list[Game] = []
        self.selected = 0
        self.busy = False
        self.injection: Injection | None = None
        self.entries: list[str] = []
        self.cancel = threading.Event()
        self._dx = self._dy = 0
        self._drag = tk.Frame(self, bg=self.theme["bg"], height=34)
        self._drag.pack(fill="x")
        self._drag.bind("<ButtonPress-1>", self._press)
        self._drag.bind("<B1-Motion>", self._move)
        self.body = tk.Frame(self, bg=self.theme["bg"])
        self.body.pack(fill="both", expand=True, padx=1, pady=(0, 1))
        self._build_header()
        self._show_selection()
        self.refresh()
        if preselect_pid is not None:
            for i, game in enumerate(self.targets):
                if game.pid == preselect_pid:
                    self.selected = i
                    break
        self.bind("<Escape>", lambda _: self.cancel.set())

    def _press(self, event):
        self._dx, self._dy = event.x, event.y

    def _move(self, event):
        self.geometry(f"+{self.winfo_x() + event.x - self._dx}+{self.winfo_y() + event.y - self._dy}")

    def _label(self, parent, text, size=9, muted=False, **kwargs):
        return tk.Label(parent, text=text, font=("Segoe UI", size),
                        fg=self.theme["muted"] if muted else self.theme["fg"],
                        bg=self.theme["bg"], **kwargs)

    def _button(self, parent, text, command, padx=12):
        label = tk.Label(parent, text=text, font=("Segoe UI", 9), fg=self.theme["fg"],
                         bg=self.theme["button"], padx=padx, pady=4, cursor="hand2")
        label.bind("<Button-1>", lambda _: command())
        label.bind("<Enter>", lambda _: label.configure(bg=self.theme["hover"]))
        label.bind("<Leave>", lambda _: label.configure(bg=self.theme["button"]))
        return label

    def _build_header(self):
        self._label(self._drag, "System", 12).pack(side="left", padx=12)
        close = self._label(self._drag, "x", 11, True, padx=10, cursor="hand2")
        close.pack(side="right")
        close.bind("<Button-1>", lambda _: self.on_close())
        mini = self._label(self._drag, "-", 11, True, padx=10, cursor="hand2")
        mini.pack(side="right")
        mini.bind("<Button-1>", lambda _: self.iconify())
        self.sun = self._label(self._drag, "*", 11, True, padx=10, cursor="hand2")
        self.sun.pack(side="right")
        self.sun.bind("<Button-1>", lambda _: self.toggle_theme())

    def _clear_body(self):
        for child in list(self.body.winfo_children()):
            child.destroy()

    def _show_selection(self):
        self._clear_body()
        top = tk.Frame(self.body, bg=self.theme["bg"])
        top.pack(fill="x", padx=12, pady=(6, 2))
        self._label(top, "Minecraft", 10).pack(side="left")
        self._button(top, "refresh", self.refresh, 6).pack(side="right")
        self.listbox = tk.Listbox(self.body, bg=self.theme["button"], fg=self.theme["fg"],
                                  selectbackground=self.theme["hover"], relief="flat",
                                  font=("Segoe UI", 9), height=6, exportselection=False)
        self.listbox.pack(fill="both", expand=True, padx=12, pady=4)
        self.listbox.bind("<<ListboxSelect>>", lambda _: self._pick())
        self.detail = self._label(self.body, "", 8, True)
        self.detail.pack(fill="x", padx=12)
        actions = tk.Frame(self.body, bg=self.theme["bg"])
        actions.pack(fill="x", padx=12, pady=8)
        self.btn_load = self._button(actions, "load", self.start_inject, 18)
        self.btn_load.pack(side="left")
        self.btn_clean = self._button(actions, "clean", self.start_cleanup, 18)
        self.btn_clean.pack(side="left", padx=(6, 0))
        self._button(actions, "report", self.show_report, 8).pack(side="right")
        self._populate_list()

    def _populate_list(self):
        if not hasattr(self, "listbox"):
            return
        self.listbox.delete(0, "end")
        for game in self.targets:
            self.listbox.insert("end", f"{game.name}  [{game.pid}]  {game.version or '?'}  {game.title[:26]}")
        if self.targets:
            self.selected = min(self.selected, len(self.targets) - 1)
            self.listbox.selection_set(self.selected)
        self._update_detail()

    def _pick(self):
        selection = self.listbox.curselection()
        if selection:
            self.selected = int(selection[0])
            self._update_detail()

    def _update_detail(self):
        if not hasattr(self, "detail"):
            return
        if not self.targets:
            self.detail.configure(text="no running Minecraft window found")
            return
        game = self.targets[self.selected]
        self.detail.configure(text=f"PID {game.pid}  |  {game.memory_mib} MiB  |  {game.title}")

    def refresh(self):
        previous = self.targets[self.selected].pid if self.targets else None
        self.targets = find_games()
        self.selected = 0
        if previous is not None:
            for i, game in enumerate(self.targets):
                if game.pid == previous:
                    self.selected = i
                    break
        self._populate_list()

    def _show_loading(self, title: str, subtitle: str, cancellable: bool):
        self._clear_body()
        self._label(self.body, title, 13).pack(pady=(28, 6))
        self.progress = ttk.Progressbar(self.body, mode="determinate", maximum=100, length=300)
        self.progress.pack(pady=10)
        self._label(self.body, subtitle, 8, True).pack()
        footer = tk.Frame(self.body, bg=self.theme["bg"])
        footer.pack(side="bottom", fill="x", padx=12, pady=10)
        self._label(footer, subtitle, 8, True).pack(side="left")
        if cancellable:
            self._button(footer, "cancel", self.cancel.set, 8).pack(side="right")

    def _set_progress(self, value: int):
        self.after(0, lambda: self.progress.configure(value=value) if hasattr(self, "progress") else None)

    def note(self, text: str):
        stamp = time.strftime("%H:%M:%S")
        self.entries.append(f"[{stamp}] {text}")
        log(text)

    def chosen(self) -> Game | None:
        return self.targets[self.selected] if 0 <= self.selected < len(self.targets) else None

    def start_inject(self):
        if self.busy:
            return
        game = self.chosen()
        if game is None:
            return self.note("no Minecraft process selected")
        self.busy = True
        self.cancel.clear()
        self._show_loading("Loading client", f"{game.name} [{game.pid}] {game.version}", True)

        def worker():
            try:
                result = inject_client(game, self.note, self._set_progress, self.cancel.is_set)
                self.after(0, self._inject_done, result, None)
            except Exception as exc:
                self.after(0, self._inject_done, None, str(exc))

        threading.Thread(target=worker, daemon=True).start()

    def _inject_done(self, result, error):
        self.busy = False
        if result is not None:
            self.injection = result
            self.note("client loaded into PID " + str(result.pid))
        else:
            self.note("load failed: " + (error or "cancelled"))
        self._show_selection()

    def start_cleanup(self):
        # The payload's own offline_client_unload tears down renderer/hooks and
        # terminates the caller; calling it in a live game closes Minecraft.
        # No safe in-game unload exists for this build — close the game normally.
        if self.busy:
            return
        game = self.chosen()
        if game is None:
            return self.note("no Minecraft process selected")
        valid = self.injection is not None and self.injection.belongs_to(game)
        self.busy = True
        self._show_loading("Cleaning client", f"{game.version or '26.2'} [{game.pid}]", False)

        def worker():
            try:
                if valid:
                    unload_client(self.injection, self.note)
                cleanup_session_temp(self.note)
                run_cleaner(self.note)
                self.after(0, self._cleanup_done, valid, None)
            except Exception as exc:
                self.after(0, self._cleanup_done, valid, str(exc))

        threading.Thread(target=worker, daemon=True).start()

    def _cleanup_done(self, valid, error):
        self.busy = False
        if error is None:
            if valid:
                self.injection = None
            self.note("cleanup complete, Minecraft still running")
        else:
            self.note("cleanup failed: " + error)
        self._show_selection()

    def show_report(self):
        window = tk.Toplevel(self)
        window.title("report")
        window.geometry("500x360")
        window.configure(bg=self.theme["bg"])
        text = tk.Text(window, bg=self.theme["button"], fg=self.theme["fg"], relief="flat",
                       font=("Consolas", 9), wrap="word")
        text.pack(fill="both", expand=True, padx=8, pady=8)
        report = chr(10).join(["=== System Loader report ===", "time: " + time.strftime("%Y-%m-%d %H:%M:%S"),
                            "target: Minecraft 26.2", ""] + self.entries)
        text.insert("1.0", report)
        text.configure(state="disabled")
        text.bind("<Button-3>", lambda event: self.save_report(report))

    def save_report(self, report: str):
        from tkinter import filedialog
        path = filedialog.asksaveasfilename(defaultextension=".zip", filetypes=[("zip", "*.zip")])
        if not path:
            return
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("report.txt", report)

    def toggle_theme(self):
        self.theme = LIGHT if self.theme is DARK else DARK
        self.configure(bg=self.theme["line"])
        for widget in (self._drag, self.body):
            widget.configure(bg=self.theme["bg"])
        self._show_selection()

    def on_close(self):
        self.destroy()


def print_list() -> None:
    games = find_games()
    if not games:
        print("no Minecraft windows found")
        return
    for game in games:
        print(f"{game.pid}\t{game.version or '?'}\t{game.memory_mib} MiB\t{game.title}")


def main() -> None:
    if "--list" in sys.argv:
        print_list()
        return
    preselect = None
    if "--pid" in sys.argv:
        try:
            preselect = int(sys.argv[sys.argv.index("--pid") + 1])
        except (IndexError, ValueError):
            pass
    App(preselect).mainloop()


if __name__ == "__main__":
    main()
