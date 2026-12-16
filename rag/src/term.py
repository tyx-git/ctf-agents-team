"""终端语义呈现层：把状态、变化与问题映射成少量 ANSI 样式。

三条约定，保证着色只是装饰：

1. 只在交互终端启用。判定只看 ``stream.isatty()``，不读环境变量、不提供开关；
   ``--json``、管道、重定向和 agent 工具路径因此天然保持纯文本。
2. 关闭时 :meth:`Console.paint` 原样返回文本，输出与未着色版本逐字节一致。
3. 只做样式，不改文案、缩进和换行；色板按语义命名（好/注意/问题/背景），
   而不是按字段命名，避免每个打印机各造一套颜色。内容本身（题名、chunk 标签）
   保持终端默认前景色，彩色只留给状态、变化与问题。
"""

from __future__ import annotations

import io
import os
import re
from typing import TextIO

RESET = "\033[0m"

_CODES = {
    "bold": "1",
    "dim": "2",
    "bright_red": "91",
    "bright_green": "92",
    "bright_yellow": "93",
    # 256 色：214 = #ffaf00（琥珀）。
    "amber": "38;5;214",
    # 真彩色：路径 #cccccc，警告消息体 #626161（只用于 ``! path:line: <消息>`` 的后半段）。
    "path_fg": "38;2;204;204;204",
    "warning_fg": "38;2;98;97;97",
}

# 语义色板（亮暖色）：亮绿=好、亮黄=注意、亮红=问题、琥珀=标签、灰白=路径、暗灰=警告正文。
# 题名、chunk 标签、正文等输出内容不套样式，保持终端默认前景色。
_TOKENS = {
    "ok": ("bold", "bright_green"),
    "warn": ("bright_yellow",),
    "error": ("bold", "bright_red"),
    "muted": ("dim",),
    "label": ("amber",),
    "path": ("path_fg",),
    "warning": ("warning_fg",),
    "accent": ("bold", "amber"),
    "added": ("bright_green",),
    "updated": ("bright_yellow",),
    "deleted": ("bright_red",),
    "unchanged": ("dim",),
    "number": ("bold",),
    "grounded": ("bold", "bright_green"),
    "insufficient": ("bold", "bright_yellow"),
    "no_answer": ("bold", "bright_red"),
}

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

_ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004


def strip_ansi(text: str) -> str:
    """去掉 ANSI 样式序列，用于断言“着色只是装饰”。"""

    return _ANSI_RE.sub("", text)


def _enable_windows_vt(stream: TextIO) -> bool:
    """给 Windows 控制台打开 VT 处理；拿不到句柄时视为无需开启。

    PowerShell 7 / Windows Terminal 原生支持 ANSI；只有老 conhost 在
    ``SetConsoleMode`` 失败时才需要整体降级为无色，避免输出乱码转义。
    """

    try:
        import msvcrt

        handle = msvcrt.get_osfhandle(stream.fileno())
    except (AttributeError, ImportError, OSError, ValueError):
        # 不是真实控制台句柄（例如测试里的 StringIO），无需开启。
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(ctypes.c_void_p(handle), ctypes.byref(mode)):
            return False
        if mode.value & _ENABLE_VIRTUAL_TERMINAL_PROCESSING:
            return True
        return bool(
            kernel32.SetConsoleMode(
                ctypes.c_void_p(handle),
                ctypes.c_uint32(mode.value | _ENABLE_VIRTUAL_TERMINAL_PROCESSING),
            )
        )
    except (AttributeError, OSError):
        return False


def supports_color(stream: TextIO) -> bool:
    """判断输出流要不要着色：只看它是不是交互终端。"""

    try:
        if not stream.isatty():
            return False
    except Exception:  # noqa: BLE001 - isatty 异常一律按非终端处理
        return False
    if os.name != "nt":
        return True
    return _enable_windows_vt(stream)


class Console:
    """把语义样式施加到文本上；关闭时所有方法退化为恒等变换。"""

    def __init__(self, stream: TextIO, enabled: bool | None = None) -> None:
        self._stream = stream
        self._enabled = supports_color(stream) if enabled is None else bool(enabled)

    @property
    def enabled(self) -> bool:
        return self._enabled

    def write_line(self, text: str = "", *, flush: bool = False) -> None:
        """把一行写到本 Console 绑定的流，颜色与落点始终一致。"""

        print(text, file=self._stream, flush=flush)

    def write(self, text: str, *, flush: bool = False) -> None:
        """写一段不带换行的文本；流式输出用它逐片追加并立即刷新。"""

        print(text, end="", file=self._stream, flush=flush)

    def paint(self, text: str, *tokens: str) -> str:
        if not self._enabled or not text:
            return text
        styles: list[str] = []
        for token in tokens:
            for style in _TOKENS.get(token, ()):
                if style not in styles:
                    styles.append(style)
        if not styles:
            return text
        codes = ";".join(_CODES[style] for style in styles)
        return f"\033[{codes}m{text}{RESET}"

    def paint_count(self, symbol: str, value: int, token: str) -> str:
        """``+N`` / ``~N`` / ``-N`` / ``=N``：零值一律走背景色，真变化才发亮。"""

        return self.paint(f"{symbol}{value}", token if value else "unchanged")


def make_console(stream: TextIO, enabled: bool | None = None) -> Console:
    """按输出流构造 :class:`Console`；``enabled`` 仅供 ``--json`` 等场景强制关闭。"""

    return Console(stream, enabled=enabled)


def reconfigure_utf8(*streams: TextIO) -> None:
    """Windows 控制台默认 cp936，这里尽量切到 utf-8 以免中文和省略号报错。

    先 ``flush`` 再切换编码：Python 的 io 层在切换编码时若还有缓冲会抛
    ``ValueError``，而 flush 本身失败（流已关闭）反而说明无需再处理。
    """

    if os.name != "nt":
        return
    for stream in streams:
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            stream.flush()
        except (OSError, ValueError):
            continue
        for kwargs in ({"encoding": "utf-8", "errors": "replace"}, {"errors": "replace"}):
            try:
                reconfigure(**kwargs)
                break
            except (LookupError, OSError, ValueError, io.UnsupportedOperation):
                continue


__all__ = [
    "RESET",
    "Console",
    "make_console",
    "reconfigure_utf8",
    "strip_ansi",
    "supports_color",
]
