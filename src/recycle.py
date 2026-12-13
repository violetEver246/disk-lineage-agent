"""Windows 10/11 Shell recycling via IFileOperation. No unlink fallback."""

import ctypes as c
from pathlib import Path
from uuid import UUID


def _guid(value):
    return (c.c_ubyte * 16).from_buffer_copy(UUID(value).bytes_le)


def _check(result):
    if result < 0:
        raise OSError(f"Shell HRESULT 0x{result & 0xFFFFFFFF:08x}")


def _method(obj, index, *types):
    table = c.cast(obj, c.POINTER(c.POINTER(c.c_void_p))).contents
    return c.WINFUNCTYPE(c.c_long, c.c_void_p, *types)(table[index])


def send_to_recycle_bin(path: str | Path) -> tuple[bool, str]:
    p = Path(path)
    if not p.is_absolute() or p == Path(p.anchor) or p.is_junction() or p.is_symlink():
        return False, "路径不可回收"
    ole = c.windll.ole32
    operation, item = c.c_void_p(), c.c_void_p()
    initialized = False
    try:
        _check(ole.CoInitializeEx(None, 2))  # STA
        initialized = True
        cls = _guid("3ad05575-8857-4850-9277-11b85bdb8e09")
        iid = _guid("947aab5f-0a5c-4c13-b4d6-4bf7836fc9f8")
        shell_item = _guid("43826d1e-e718-42ee-bc55-a1e261c37bfe")
        _check(ole.CoCreateInstance(c.byref(cls), None, 1, c.byref(iid), c.byref(operation)))
        _check(
            c.windll.shell32.SHCreateItemFromParsingName(
                c.c_wchar_p(str(p)), None, c.byref(shell_item), c.byref(item)
            )
        )
        # RecycleOnDelete | AddUndoRecord | EarlyFailure | NoErrorUI | Silent | NoConfirmation
        _check(_method(operation, 5, c.c_uint)(operation, 0x20180414))
        _check(_method(operation, 18, c.c_void_p, c.c_void_p)(operation, item, None))
        _check(_method(operation, 21)(operation))
        aborted = c.c_int()
        _check(_method(operation, 22, c.POINTER(c.c_int))(operation, c.byref(aborted)))
        if aborted.value or p.exists():
            return False, "系统未完成回收，请检查占用和回收站设置。"
        return True, "已提交至 Windows 回收站。实际可用空间以磁盘读数为准。"
    except OSError as exc:
        return False, f"Windows 回收失败，未尝试永久删除：{exc}"
    finally:
        for obj in (item, operation):
            if obj.value:
                _method(obj, 2)(obj)
        if initialized:
            ole.CoUninitialize()
