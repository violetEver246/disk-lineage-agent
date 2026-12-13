"""Optional Windows notification icon. Only hide an exclusively owned console."""

import ctypes as c
import os
import threading
from ctypes import wintypes as w

CALLBACK = c.WINFUNCTYPE(c.c_ssize_t, w.HWND, w.UINT, c.c_size_t, c.c_ssize_t)
WM_ICON = 0x8001
WM_CLOSE = 0x10
WM_DESTROY = 2


class WindowClass(c.Structure):
    _fields_ = [
        ("style", w.UINT),
        ("proc", CALLBACK),
        ("clsExtra", c.c_int),
        ("wndExtra", c.c_int),
        ("instance", w.HINSTANCE),
        ("icon", w.HICON),
        ("cursor", w.HANDLE),
        ("background", w.HBRUSH),
        ("menu", w.LPCWSTR),
        ("name", w.LPCWSTR),
    ]


class Icon(c.Structure):
    # NOTIFYICONDATAW v2 layout
    _fields_ = [
        ("size", w.DWORD),
        ("window", w.HWND),
        ("id", w.UINT),
        ("flags", w.UINT),
        ("callback", w.UINT),
        ("icon", w.HICON),
        ("tip", w.WCHAR * 128),
        ("state", w.DWORD),
        ("mask", w.DWORD),
        ("info", w.WCHAR * 256),
        ("timeout", w.UINT),
        ("title", w.WCHAR * 64),
        ("info_flags", w.DWORD),
    ]


class Tray:
    def __init__(self, url, shutdown):
        self.url, self.shutdown = url, shutdown
        self.ready = threading.Event()
        self.window = None
        self.console = None
        self.thread = threading.Thread(target=self._run, name="tray", daemon=True)

    def start(self, hide=False):
        self.thread.start()
        if not self.ready.wait(3) or not self.window:
            return False
        if hide:
            kernel = c.windll.kernel32
            kernel.GetConsoleWindow.restype = w.HWND
            # PyInstaller bootloader and its Python child can share a console.
            pids = (w.DWORD * 4)()
            count = kernel.GetConsoleProcessList(pids, len(pids))
            if count in (1, 2) and set(pids[:count]) <= {os.getpid(), os.getppid()}:
                self.console = kernel.GetConsoleWindow()
                if self.console:
                    c.windll.user32.ShowWindow(w.HWND(self.console), 0)
        return True

    def close(self):
        if self.window:
            c.windll.user32.PostMessageW(w.HWND(self.window), WM_CLOSE, 0, 0)
            self.thread.join(2)

    def _run(self):
        user = c.WinDLL("user32", use_last_error=True)
        shell = c.WinDLL("shell32")
        kernel = c.WinDLL("kernel32")
        user.CreateWindowExW.restype = w.HWND
        user.CreatePopupMenu.restype = w.HMENU
        user.LoadIconW.restype = w.HICON
        user.DefWindowProcW.restype = c.c_ssize_t
        kernel.GetModuleHandleW.restype = w.HINSTANCE
        instance = w.HINSTANCE(kernel.GetModuleHandleW(None))
        name = "DiskLineageTray" + str(os.getpid())
        restart = user.RegisterWindowMessageW("TaskbarCreated")
        icon = Icon()

        @CALLBACK
        def proc(hwnd, msg, wp, lp):
            handle = w.HWND(hwnd)
            if msg == WM_ICON:
                if lp == 0x202:
                    os.startfile(self.url)
                elif lp == 0x205:
                    menu = w.HMENU(user.CreatePopupMenu())
                    try:
                        user.AppendMenuW(menu, 0, 1, "打开控制台")
                        user.AppendMenuW(menu, 0, 2, "退出 Disk Lineage Agent")
                        point = w.POINT()
                        user.GetCursorPos(c.byref(point))
                        user.SetForegroundWindow(handle)
                        action = user.TrackPopupMenu(menu, 0x102, point.x, point.y, 0, handle, None)
                        if action == 1:
                            os.startfile(self.url)
                        elif action == 2:
                            threading.Thread(target=self.shutdown, daemon=True).start()
                    finally:
                        user.DestroyMenu(menu)
                return 0
            if msg == restart and restart and icon.window:
                shell.Shell_NotifyIconW(0, c.byref(icon))
                return 0
            if msg == WM_DESTROY:
                user.PostQuitMessage(0)
                return 0
            return user.DefWindowProcW(handle, msg, c.c_size_t(wp), c.c_ssize_t(lp))

        wc = WindowClass()
        wc.proc, wc.instance, wc.name = proc, instance, name
        if not user.RegisterClassW(c.byref(wc)):
            self.ready.set()
            return
        try:
            hwnd = user.CreateWindowExW(0, name, name, 0, 0, 0, 0, 0, None, None, instance, None)
            if not hwnd:
                return
            icon.size, icon.window, icon.id = c.sizeof(icon), hwnd, 1
            icon.flags, icon.callback, icon.icon = 7, WM_ICON, user.LoadIconW(None, 32512)
            icon.tip = "Disk Lineage Agent · 单击打开，右键退出"
            if not shell.Shell_NotifyIconW(0, c.byref(icon)):
                user.DestroyWindow(w.HWND(hwnd))
                return
            self.window = hwnd
            self.ready.set()
            msg = w.MSG()
            while user.GetMessageW(c.byref(msg), None, 0, 0) > 0:
                user.TranslateMessage(c.byref(msg))
                user.DispatchMessageW(c.byref(msg))
        finally:
            if self.window:
                shell.Shell_NotifyIconW(2, c.byref(icon))
            self.window = None
            self.ready.set()
            user.UnregisterClassW(name, instance)
