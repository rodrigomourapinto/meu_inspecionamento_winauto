"""Inspetor de janelas e controles Windows (pywinauto) em PySide6 sem travar a interface."""

from __future__ import annotations

import ctypes
import os
import queue
import re
import subprocess
import sys
import warnings
from datetime import datetime
from pathlib import Path
from typing import Any


from PySide6.QtCore import (
    QAbstractTableModel,
    QByteArray,
    QCoreApplication,
    QLocale,
    QModelIndex,
    QSettings,
    QSortFilterProxyModel,
    QThread,
    QTimer,
    Qt,
    Signal,
)
from PySide6.QtGui import (
    QColor,
    QFont,
    QGuiApplication,
    QIntValidator,
    QPainter,
    QPen,
    QPixmap,
    QStandardItem,
    QStandardItemModel,
)
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSplitter,
    QTableView,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTreeView,
    QVBoxLayout,
    QWidget,
)

try:
    from ui_theme import gerar_stylesheet_principal
except ImportError:
    def gerar_stylesheet_principal(_tema: str) -> str:
        return ""

_ROLE_PROPS = Qt.UserRole + 1
_ROLE_ELEMENT = Qt.UserRole + 2
_ROLE_LOADED = Qt.UserRole + 3
_ROLE_PLACEHOLDER = Qt.UserRole + 4
_ROLE_UID = Qt.UserRole + 5
_ROLE_PID = Qt.UserRole + 6
_ROLE_PPID = Qt.UserRole + 7
_ROLE_PROC_NAME = Qt.UserRole + 8

_MAX_SUBTREE_NODES = 400

_COMMON_PROPS: tuple[str, ...] = (
    "control_id",
    "class_name",
    "enabled",
    "handle",
    "name",
    "process_id",
    "rectangle",
    "rich_text",
    "visible",
)

_BACKEND_EXTRA_PROPS: dict[str, tuple[str, ...]] = {
    "uia": ("automation_id", "control_type", "element", "framework_id", "runtime_id"),
    "atspi": ("control_type", "runtime_id"),
    "win32": (),
}

_BACKEND_REGISTRY: dict[str, Any] | None = None


def _get_pywinauto_backends() -> dict[str, Any]:
    """Importa pywinauto sob demanda após QApplication definir o contexto de DPI do processo."""
    global _BACKEND_REGISTRY
    if _BACKEND_REGISTRY is None:
        warnings.simplefilter("ignore", UserWarning)
        if not hasattr(sys, "coinit_flags"):
            sys.coinit_flags = 2
        from pywinauto import backend
        _BACKEND_REGISTRY = backend.registry.backends
    return _BACKEND_REGISTRY


def _default_backend() -> str:
    return "atspi" if sys.platform.startswith("linux") else "uia"


def _snapshot_process_map() -> dict[int, tuple[int, str]]:
    """Retorna `{pid: (parent_process_id, nome_executavel)}` via Toolhelp32 (Windows) ou /proc (Linux)."""
    mapa: dict[int, tuple[int, str]] = {}
    if sys.platform == "win32":
        from ctypes import wintypes

        TH32CS_SNAPPROCESS = 0x00000002
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

        class _PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", wintypes.LONG),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260),
            ]

        try:
            k32 = ctypes.windll.kernel32
            snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            if snap == INVALID_HANDLE_VALUE:
                return mapa
            pe = _PROCESSENTRY32W()
            pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
            try:
                if k32.Process32FirstW(snap, ctypes.byref(pe)):
                    while True:
                        mapa[int(pe.th32ProcessID)] = (int(pe.th32ParentProcessID), pe.szExeFile)
                        if not k32.Process32NextW(snap, ctypes.byref(pe)):
                            break
            finally:
                k32.CloseHandle(snap)
        except Exception:
            pass
    elif sys.platform.startswith("linux"):
        try:
            for p in Path("/proc").iterdir():
                if not p.name.isdigit():
                    continue
                try:
                    stat_txt = (p / "stat").read_text(encoding="utf-8", errors="ignore")
                    rparen = stat_txt.rfind(")")
                    if rparen > 0:
                        name = stat_txt[stat_txt.find("(") + 1 : rparen]
                        rest = stat_txt[rparen + 2 :].split()
                        if len(rest) >= 2:
                            mapa[int(p.name)] = (int(rest[1]), name)
                except Exception:
                    continue
        except Exception:
            pass
    return mapa


def _safe_int_attr(element_info: Any, attr: str) -> int | None:
    try:
        val = getattr(element_info, attr)
        return None if val is None or val == "" else int(val)
    except Exception:
        return None


def _encontrar_hwnd_por_pid(pid: int | None) -> int | None:
    """Encontra o HWND da janela principal visível associada a um `process_id` no Windows."""
    if sys.platform != "win32" or pid is None:
        return None
    try:
        user32 = ctypes.windll.user32
        encontrados: list[tuple[bool, int]] = []
        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

        def _cb(hwnd, _lparam):
            win_pid = ctypes.c_ulong()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(win_pid))
            if int(win_pid.value) == int(pid):
                visivel = bool(user32.IsWindowVisible(hwnd))
                if visivel or not encontrados:
                    encontrados.append((visivel, int(hwnd)))
            return True

        user32.EnumWindows(WNDENUMPROC(_cb), 0)
        for visivel, hwnd in encontrados:
            if visivel:
                return hwnd
        return encontrados[0][1] if encontrados else None
    except Exception:
        return None


class _WIN32_RECT(ctypes.Structure):
    _fields_ = [
        ("left", ctypes.c_long),
        ("top", ctypes.c_long),
        ("right", ctypes.c_long),
        ("bottom", ctypes.c_long),
    ]


def _obter_rect_hwnd(hwnd: int | None) -> tuple[int, int, int, int] | None:
    """Obtém `(left, top, right, bottom)` via Win32 `GetWindowRect`."""
    if sys.platform != "win32" or not hwnd:
        return None
    try:
        rect = _WIN32_RECT()
        if ctypes.windll.user32.GetWindowRect(ctypes.c_void_p(int(hwnd)), ctypes.byref(rect)):
            if rect.right > rect.left and rect.bottom > rect.top:
                return (int(rect.left), int(rect.top), int(rect.right), int(rect.bottom))
    except Exception:
        pass
    return None


def _obter_rect_visivel_dwm(hwnd: int | None) -> tuple[int, int, int, int] | None:
    """Obtém a área visível real da janela via DWM (`DWMWA_EXTENDED_FRAME_BOUNDS`), sem sombra/borda invisível."""
    if sys.platform != "win32" or not hwnd:
        return None
    try:
        user32 = ctypes.windll.user32
        alvo = int(hwnd)
        if not user32.IsWindow(alvo):
            return None
        raiz = int(user32.GetAncestor(alvo, 2) or alvo)  # GA_ROOT = 2
        if user32.IsWindow(raiz):
            alvo = raiz
        rect = _WIN32_RECT()
        hr = ctypes.windll.dwmapi.DwmGetWindowAttribute(
            ctypes.c_void_p(alvo),
            9,  # DWMWA_EXTENDED_FRAME_BOUNDS
            ctypes.byref(rect),
            ctypes.sizeof(rect),
        )
        if hr == 0 and rect.right > rect.left and rect.bottom > rect.top:
            return (int(rect.left), int(rect.top), int(rect.right), int(rect.bottom))
    except Exception:
        pass
    return None


def _trazer_hwnd_para_frente(hwnd: int | None) -> bool:
    """Restaura (se minimizada) e traz uma janela Win32 para o primeiro plano."""
    if sys.platform != "win32" or not hwnd:
        return False
    try:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        alvo = int(hwnd)
        if not user32.IsWindow(alvo):
            return False
        raiz = int(user32.GetAncestor(alvo, 2) or alvo)  # GA_ROOT = 2
        if user32.IsWindow(raiz):
            alvo = raiz

        if user32.IsIconic(alvo):
            user32.ShowWindow(alvo, 9)  # SW_RESTORE
        else:
            user32.ShowWindow(alvo, 5)  # SW_SHOW

        fg = user32.GetForegroundWindow()
        cur_tid = kernel32.GetCurrentThreadId()
        fg_tid = user32.GetWindowThreadProcessId(fg, None) if fg else 0
        tgt_tid = user32.GetWindowThreadProcessId(alvo, None)

        attached_fg = False
        attached_tgt = False
        try:
            if fg_tid and fg_tid != cur_tid:
                attached_fg = bool(user32.AttachThreadInput(cur_tid, fg_tid, True))
            if tgt_tid and tgt_tid != cur_tid and tgt_tid != fg_tid:
                attached_tgt = bool(user32.AttachThreadInput(cur_tid, tgt_tid, True))
            user32.BringWindowToTop(alvo)
            user32.SetForegroundWindow(alvo)
        finally:
            if attached_tgt:
                user32.AttachThreadInput(cur_tid, tgt_tid, False)
            if attached_fg:
                user32.AttachThreadInput(cur_tid, fg_tid, False)
        return True
    except Exception:
        return False


def _resolver_pid_ppid(
    element_info: Any,
    proc_map: dict[int, tuple[int, str]] | None = None,
) -> tuple[int | None, int | None, str]:
    """Extrai `(process_id, parent_process_id, process_name)` de forma segura."""
    if element_info is None:
        return None, None, ""
    pid = _safe_int_attr(element_info, "process_id")
    ppid = _safe_int_attr(element_info, "parent_process_id")
    exe = ""
    if proc_map and pid is not None and pid in proc_map:
        snap_ppid, exe = proc_map[pid]
        if ppid is None:
            ppid = snap_ppid
    elif pid is not None and pid == os.getpid() and ppid is None:
        ppid = os.getppid()
    return pid, ppid, exe


def _safe_attr(element_info: Any, attr: str) -> str:
    try:
        val = getattr(element_info, attr)
        return "" if val is None else str(val)
    except Exception as exc:
        return f"<indisponível: {exc.__class__.__name__}>"


def extract_element_properties(
    element_info: Any,
    backend_name: str,
    proc_map: dict[int, tuple[int, str]] | None = None,
) -> list[tuple[str, str]]:
    """Extrai de forma segura as propriedades comuns, parent_process_id e específicas do backend."""
    if proc_map is None:
        proc_map = _snapshot_process_map()
    pid, ppid, exe = _resolver_pid_ppid(element_info, proc_map)
    props: list[tuple[str, str]] = []
    for attr in _COMMON_PROPS:
        props.append((attr, _safe_attr(element_info, attr)))
        if attr == "process_id":
            props.append(("parent_process_id", "" if ppid is None else str(ppid)))
            props.append(("process_name", exe))
    for attr in _BACKEND_EXTRA_PROPS.get(backend_name, ()):
        props.append((attr, _safe_attr(element_info, attr)))
    return props


def format_element_label(element_info: Any, backend_name: str, pid: int | None = None) -> str:
    """Formata o rótulo legível do nó na árvore de controles sem consultas UIA lentas extras."""
    nome = _safe_attr(element_info, "name")
    pid_tag = f" [PID {pid}]" if pid is not None and pid > 0 else ""
    if backend_name in ("uia", "atspi"):
        ctrl_type = _safe_attr(element_info, "control_type")
        return f'{ctrl_type} "{nome}"{pid_tag}'
    cls_name = _safe_attr(element_info, "class_name")
    ctrl_id = _safe_attr(element_info, "control_id")
    return f'{cls_name} "{nome}" (id={ctrl_id}){pid_tag}'


def _auto_id_eh_volatil(auto_id: str, handle: int | None = None) -> bool:
    """Identifica AutomationIds dinâmicos gerados por UIA a partir de HWNDs/números."""
    if not auto_id or auto_id.startswith("<indisponível"):
        return True
    limpo = auto_id.strip()
    if limpo.lstrip("-").isdigit():
        return True
    if handle is not None and limpo == str(handle):
        return True
    return False


def _mesmo_elemento(el_a: Any, el_b: Any) -> bool:
    """Compara dois element_info por identidade, runtime_id (UIA) ou igualdade/handle."""
    if el_a is None or el_b is None:
        return False
    if el_a is el_b:
        return True
    try:
        rt_a = getattr(el_a, "runtime_id", None)
        rt_b = getattr(el_b, "runtime_id", None)
        if isinstance(rt_a, (tuple, list)) and isinstance(rt_b, (tuple, list)) and rt_a and rt_b:
            return bool(rt_a == rt_b)
    except Exception:
        pass
    try:
        if el_a == el_b:
            return True
    except Exception:
        pass
    h_a = _safe_int_attr(el_a, "handle")
    h_b = _safe_int_attr(el_b, "handle")
    if h_a and h_b and h_a == h_b:
        return True
    return False


def _encontrar_janela_escopo(element_info: Any) -> Any:
    """Sobe pela árvore de pais até a janela de topo do mesmo processo."""
    pid = _safe_int_attr(element_info, "process_id")
    cur = element_info
    ultimo = element_info
    for _ in range(32):
        try:
            pai = getattr(cur, "parent", None)
            if callable(pai):
                pai = pai()
        except Exception:
            pai = None
        if pai is None:
            break
        p_cls = _safe_attr(pai, "class_name")
        p_pid = _safe_int_attr(pai, "process_id")
        if p_cls == "#32769":
            return cur
        if pid is not None and p_pid is not None and p_pid != pid:
            return ultimo
        ultimo = pai
        cur = pai
    return ultimo


def _calcular_indices_no_escopo(
    target_el: Any,
    backend_name: str,
    target_cls: str,
    target_ctrl_type: str,
    target_title: str,
    target_auto_id: str,
    max_scan: int = 600,
    scope_override: Any = None,
) -> tuple[int | None, int, int | None, int]:
    """Calcula `(found_index, total_criterio, cls_index, cls_total)` em pré-ordem na janela pai (ou `scope_override`)."""
    scope_el = scope_override if scope_override is not None else _encontrar_janela_escopo(target_el)
    if scope_el is None or _mesmo_elemento(scope_el, target_el):
        return None, 0, None, 0

    crit_idx: int | None = None
    crit_total = 0
    cls_idx: int | None = None
    cls_total = 0
    visitados = 0
    encontrou_alvo = False

    def _visitar(node: Any) -> None:
        nonlocal crit_idx, crit_total, cls_idx, cls_total, visitados, encontrou_alvo
        if node is None or visitados >= max_scan:
            return
        visitados += 1

        n_cls = _safe_attr(node, "class_name")
        eh_alvo = _mesmo_elemento(node, target_el)

        if target_cls and n_cls == target_cls:
            if eh_alvo and cls_idx is None:
                cls_idx = cls_total
            cls_total += 1

        combina = True
        if target_cls and n_cls != target_cls:
            combina = False
        if combina and target_ctrl_type:
            n_ct = _safe_attr(node, "control_type") if backend_name in ("uia", "atspi") else ""
            if n_ct != target_ctrl_type:
                combina = False
        if combina and target_title:
            if _safe_attr(node, "name") != target_title:
                combina = False
        if combina and target_auto_id:
            n_aid = _safe_attr(node, "automation_id") if backend_name == "uia" else ""
            if n_aid != target_auto_id:
                combina = False

        if combina:
            if eh_alvo and crit_idx is None:
                crit_idx = crit_total
            crit_total += 1

        if eh_alvo:
            encontrou_alvo = True

        try:
            filhos = node.children()
        except Exception:
            filhos = []
        for ch in filhos:
            if visitados >= max_scan:
                break
            _visitar(ch)

    try:
        raiz_filhos = scope_el.children()
    except Exception:
        raiz_filhos = []
    for ch in raiz_filhos:
        if visitados >= max_scan:
            break
        _visitar(ch)

    if not encontrou_alvo:
        return None, crit_total, None, cls_total
    return crit_idx, crit_total, cls_idx, cls_total


def _extrair_criterios_locator(
    element_info: Any,
    backend_name: str,
) -> tuple[dict[str, Any], str, str, int | None]:
    """Extrai critérios estáveis `(criterios, cls_name, ctrl_type, handle)` sem `auto_id` volátil."""
    raw_auto_id = _safe_attr(element_info, "automation_id") if backend_name == "uia" else ""
    handle = _safe_int_attr(element_info, "handle")
    auto_id = "" if _auto_id_eh_volatil(raw_auto_id, handle) else raw_auto_id
    nome = _safe_attr(element_info, "name")
    ctrl_type = _safe_attr(element_info, "control_type") if backend_name in ("uia", "atspi") else ""
    cls_name = _safe_attr(element_info, "class_name")
    ctrl_id = _safe_attr(element_info, "control_id")

    if auto_id.startswith("<indisponível"):
        auto_id = ""
    if nome.startswith("<indisponível"):
        nome = ""
    if ctrl_type.startswith("<indisponível"):
        ctrl_type = ""
    if cls_name.startswith("<indisponível"):
        cls_name = ""
    if ctrl_id.startswith("<indisponível"):
        ctrl_id = ""

    # Em campos editáveis sem auto_id estável, evita travar o locator pelo conteúdo digitado
    titulo_uso = "" if (ctrl_type in ("Edit", "Document") and not auto_id) else nome

    criterios: dict[str, Any] = {}
    if auto_id:
        criterios["auto_id"] = auto_id
    if titulo_uso:
        criterios["title"] = titulo_uso
    if cls_name:
        criterios["class_name"] = cls_name
    if ctrl_type:
        criterios["control_type"] = ctrl_type
    if (not auto_id) and (not cls_name) and ctrl_id and ctrl_id not in ("0", "") and (handle is None or ctrl_id != str(handle)):
        criterios["control_id"] = int(ctrl_id) if ctrl_id.lstrip("-").isdigit() else ctrl_id
    return criterios, cls_name, ctrl_type, handle


def _formatar_kwargs_locator(criterios: dict[str, Any]) -> str:
    partes: list[str] = []
    for k, v in criterios.items():
        if k in ("found_index", "control_id") and isinstance(v, int):
            partes.append(f"{k}={v}")
        else:
            partes.append(f"{k}={v!r}")
    return ", ".join(partes)


def build_pywinauto_locator(element_info: Any, backend_name: str, calcular_indice: bool = True) -> str:
    """Gera snippet Python preciso priorizando `class_name`, `control_type` e índice em vez de `auto_id` volátil."""
    if element_info is None:
        return ""
    criterios, cls_name, ctrl_type, _handle = _extrair_criterios_locator(element_info, backend_name)
    if not criterios:
        return "# Nenhum identificador disponível para este nó"

    crit_idx = crit_total = cls_idx = cls_total = None
    if calcular_indice and (cls_name or ctrl_type or criterios.get("title")):
        crit_idx, crit_total, cls_idx, cls_total = _calcular_indices_no_escopo(
            element_info,
            backend_name,
            target_cls=cls_name,
            target_ctrl_type=ctrl_type,
            target_title=str(criterios.get("title") or ""),
            target_auto_id=str(criterios.get("auto_id") or ""),
        )
        if crit_idx is not None and crit_total is not None and crit_total > 1:
            criterios["found_index"] = crit_idx

    linha_principal = f"window.child_window({_formatar_kwargs_locator(criterios)})"
    if cls_name and cls_idx is not None and cls_total:
        return (
            f"{linha_principal}\n"
            f"# {cls_name}[{cls_idx}] ({cls_idx + 1} de {cls_total}) -> "
            f"window.descendants(class_name={cls_name!r})[{cls_idx}]"
        )
    return linha_principal


def build_pywinauto_cascade_script(element_info: Any, backend_name: str, max_scan: int = 400) -> str:
    """Gera script Python rápido em cascata desde `Application -> window` até o controle/botão."""
    if element_info is None:
        return ""

    # Sobe a árvore até o nó abaixo do Desktop (#32769)
    cadeia_reversa: list[Any] = []
    cur = element_info
    vistos: set[int] = set()
    for _ in range(32):
        if cur is None or id(cur) in vistos:
            break
        vistos.add(id(cur))
        c_cls = _safe_attr(cur, "class_name")
        if c_cls == "#32769":
            break
        cadeia_reversa.append(cur)
        try:
            pai = getattr(cur, "parent", None)
            if callable(pai):
                pai = pai()
        except Exception:
            pai = None
        if pai is None or _safe_attr(pai, "class_name") == "#32769":
            break
        cur = pai

    cadeia = list(reversed(cadeia_reversa)) or [element_info]
    top_win = cadeia[0]
    pid = _safe_int_attr(element_info, "process_id") or _safe_int_attr(top_win, "process_id")

    crit_win, win_cls, win_ct, _ = _extrair_criterios_locator(top_win, backend_name)
    linhas = [
        "from pywinauto.application import Application",
        "",
        (
            f"app = Application(backend={backend_name!r}).connect(process={pid})"
            if pid is not None
            else f"app = Application(backend={backend_name!r})"
        ),
        (
            f"window = app.window({_formatar_kwargs_locator(crit_win)})"
            if crit_win
            else "window = app.top_window()"
        ),
    ]

    anchor_el = top_win
    passos: list[str] = []
    for node in cadeia[1:]:
        eh_final = _mesmo_elemento(node, element_info)
        crit_step, step_cls, step_ct, _ = _extrair_criterios_locator(node, backend_name)
        if not crit_step:
            if not eh_final:
                continue
            crit_step = {}
        if crit_step:
            c_idx, c_total, _, _ = _calcular_indices_no_escopo(
                node,
                backend_name,
                target_cls=step_cls,
                target_ctrl_type=step_ct,
                target_title=str(crit_step.get("title") or ""),
                target_auto_id=str(crit_step.get("auto_id") or ""),
                max_scan=max_scan,
                scope_override=anchor_el,
            )
            if c_idx is not None and c_total is not None and c_total > 1:
                crit_step["found_index"] = c_idx
        kw = _formatar_kwargs_locator(crit_step)
        passos.append(f".child_window({kw})" if kw else ".child_window()")
        anchor_el = node

    if passos:
        linhas.append("controle = (")
        linhas.append("    window")
        for p in passos:
            linhas.append(f"    {p}")
        linhas.append(")")
    else:
        linhas.append("controle = window")

    _, _, alvo_ct, _ = _extrair_criterios_locator(element_info, backend_name)
    if alvo_ct in ("Button", "CheckBox", "RadioButton", "MenuItem", "TabItem", "Hyperlink"):
        linhas.append("controle.click_input()")
    elif alvo_ct in ("Edit", "Document"):
        linhas.append("# controle.set_text('texto')")
    else:
        linhas.append("# controle.click_input()")
    return "\n".join(linhas)


def _extrair_rect_tupla(element_info: Any) -> tuple[int, int, int, int] | None:
    """Extrai `(left, top, right, bottom)` de um element_info ou None."""
    if element_info is None:
        return None
    try:
        rect = getattr(element_info, "rectangle", None)
        if rect is None:
            return None
        if all(hasattr(rect, a) for a in ("left", "top", "right", "bottom")):
            vals = (int(rect.left), int(rect.top), int(rect.right), int(rect.bottom))
        elif isinstance(rect, (tuple, list)) and len(rect) >= 4:
            vals = tuple(int(v) for v in rect[:4])
        else:
            nums = re.findall(r"-?\d+", str(rect))
            if len(nums) < 4:
                return None
            vals = tuple(int(v) for v in nums[:4])
        if vals[2] > vals[0] and vals[3] > vals[1]:
            return vals
    except Exception:
        pass
    return None


def _resolver_wrapper(element_info: Any, backend_name: str) -> Any:
    """Retorna o wrapper pywinauto especializado (ou o próprio mock em testes)."""
    if element_info is None:
        return None
    if any(hasattr(element_info, m) for m in ("click", "set_text", "set_focus", "window_text")):
        return element_info
    backends = _get_pywinauto_backends()
    if backend_name == "uia":
        try:
            from pywinauto.controls.uiawrapper import UIAWrapper
            return UIAWrapper(element_info)
        except Exception:
            pass
    elif backend_name == "win32":
        try:
            from pywinauto.controls.hwndwrapper import HwndWrapper
            return HwndWrapper(element_info)
        except Exception:
            pass
    return backends[backend_name].generic_wrapper_class(element_info)


def _extrair_texto_controle(wrapper: Any, element_info: Any) -> str:
    """Extrai texto/valor de um controle tentando APIs específicas antes de cair para `window_text()`."""
    if hasattr(wrapper, "get_text"):
        try:
            res = wrapper.get_text()
            if res not in (None, ""):
                return str(res)
        except Exception:
            pass
    if hasattr(wrapper, "get_value"):
        try:
            res = wrapper.get_value()
            if res not in (None, ""):
                return str(res)
        except Exception:
            pass
    iface_val = getattr(wrapper, "iface_value", None)
    if iface_val is not None:
        try:
            res = getattr(iface_val, "CurrentValue", None)
            if res not in (None, ""):
                return str(res)
        except Exception:
            pass
    if hasattr(wrapper, "text_block"):
        try:
            res = wrapper.text_block()
            if res not in (None, ""):
                return str(res)
        except Exception:
            pass
    if hasattr(wrapper, "legacy_properties"):
        try:
            leg = wrapper.legacy_properties()
            if isinstance(leg, dict) and leg.get("Value") not in (None, ""):
                return str(leg["Value"])
        except Exception:
            pass
    if hasattr(wrapper, "window_text"):
        try:
            res = wrapper.window_text()
            if res not in (None, ""):
                return str(res)
        except Exception:
            pass
    if hasattr(wrapper, "texts"):
        try:
            partes = [str(t) for t in wrapper.texts() if t not in (None, "")]
            if partes:
                return " ".join(partes)
        except Exception:
            pass
    res = getattr(element_info, "name", "")
    return "" if res is None else str(res)


def _executar_acao_controle(element_info: Any, backend_name: str, acao: str, texto: str = "") -> str:
    """Executa `window_text`, `get_text`, `click`, `clique_direito`, `set_focus` ou `set_text` no controle."""
    wrapper = _resolver_wrapper(element_info, backend_name)
    if wrapper is None:
        raise ValueError("Controle inválido ou não disponível.")

    if acao == "window_text":
        if hasattr(wrapper, "window_text"):
            res = wrapper.window_text()
        else:
            res = getattr(element_info, "name", "")
        return "" if res is None else str(res)

    if acao == "get_text":
        return _extrair_texto_controle(wrapper, element_info)

    if acao == "cascade":
        return build_pywinauto_cascade_script(element_info, backend_name)

    if acao == "set_focus":
        wrapper.set_focus()
        return "Foco aplicado"

    if acao == "click":
        if hasattr(wrapper, "click"):
            wrapper.click()
            return "click() executado"
        if hasattr(wrapper, "click_input"):
            wrapper.click_input()
            return "click_input() executado"
        if hasattr(wrapper, "invoke"):
            wrapper.invoke()
            return "invoke() executado"
        raise AttributeError("Controle não suporta click/invoke")

    if acao == "clique_direito":
        if hasattr(wrapper, "right_click"):
            wrapper.right_click()
            return "right_click() executado"
        if hasattr(wrapper, "right_click_input"):
            wrapper.right_click_input()
            return "right_click_input() executado"
        if hasattr(wrapper, "click_input"):
            wrapper.click_input(button="right")
            return "click_input(button='right') executado"
        raise AttributeError("Controle não suporta clique direito")

    if acao == "set_text":
        if hasattr(wrapper, "set_text"):
            wrapper.set_text(texto)
            return f"set_text({texto!r}) executado"
        if hasattr(wrapper, "set_edit_text"):
            wrapper.set_edit_text(texto)
            return f"set_edit_text({texto!r}) executado"
        iface_val = getattr(wrapper, "iface_value", None)
        if iface_val is not None and hasattr(iface_val, "SetValue"):
            iface_val.SetValue(texto)
            return f"SetValue({texto!r}) executado"
        if hasattr(wrapper, "set_focus") and hasattr(wrapper, "type_keys"):
            wrapper.set_focus()
            wrapper.type_keys(texto, with_spaces=True)
            return f"type_keys({texto!r}) executado"
        raise AttributeError("Controle não suporta set_text/set_edit_text")

    raise ValueError(f"Ação desconhecida: {acao}")


def _collect_subtree(
    element_info: Any,
    backend_name: str,
    depth: int,
    is_canceled,
    counter: list[int],
    max_nodes: int = _MAX_SUBTREE_NODES,
    proc_map: dict[int, tuple[int, str]] | None = None,
    register_el=None,
    pid_filter: int | None = None,
    repassar_ppid: bool = True,
    pid_expand_depth: int = 6,
) -> list[dict[str, Any]]:
    """Coleta subárvore em Python puro (segura para executar em QThread fora da GUI)."""
    if element_info is None or is_canceled() or counter[0] >= max_nodes:
        return []
    if proc_map is None:
        proc_map = _snapshot_process_map()
    try:
        children = list(element_info.children())
    except Exception:
        return []

    nodes: list[dict[str, Any]] = []
    for child in children:
        if is_canceled() or counter[0] >= max_nodes:
            break
        counter[0] += 1
        pid, ppid, exe = _resolver_pid_ppid(child, proc_map)
        sub_depth = depth - 1
        if pid_filter is not None and _pid_combina_filtro(pid, ppid, pid_filter, repassar_ppid, proc_map):
            sub_depth = max(sub_depth, max(0, pid_expand_depth - 1))
        sub = (
            _collect_subtree(
                child,
                backend_name,
                sub_depth,
                is_canceled,
                counter,
                max_nodes,
                proc_map,
                register_el=register_el,
                pid_filter=None,
            )
            if (depth > 0 or (pid_filter is not None and _pid_combina_filtro(pid, ppid, pid_filter, repassar_ppid, proc_map)))
            else None
        )
        ref = register_el(child) if register_el is not None else child
        nodes.append({
            "element": ref,
            "label": format_element_label(child, backend_name, pid=pid),
            "pid": pid,
            "ppid": ppid,
            "proc_name": exe,
            "children": sub,
        })
    return nodes


_MTA_COOKIE: ctypes.c_void_p | None = None


def _ensure_com_mta_usage() -> None:
    """Mantém o apartamento COM MTA ativo entre ciclos de workers para proteger singletons do comtypes."""
    global _MTA_COOKIE
    if sys.platform != "win32" or _MTA_COOKIE is not None:
        return
    try:
        cookie = ctypes.c_void_p()
        if ctypes.windll.ole32.CoIncrementMTAUsage(ctypes.byref(cookie)) == 0:
            _MTA_COOKIE = cookie
    except Exception:
        pass


class _UiaTaskWorker(QThread):
    """Thread dedicada para consultas pywinauto/UIA sem cruzar objetos COM com a thread da GUI."""

    root_loaded = Signal(int, str, object, object, object)       # gen, backend, root_meta, tree_nodes, proc_map
    children_loaded = Signal(int, object, object, bool, object)  # gen, item_id, tree_nodes, hit_limit, proc_map
    props_loaded = Signal(int, object, object, list, str, object)# gen, item_id, el_ref, props, locator, proc_map
    action_done = Signal(int, object, str, str, str)             # gen, item_id, acao, texto, resultado
    capture_ready = Signal(int, object)                          # gen, capture_info dict
    task_error = Signal(int, str)                                # gen, msg
    busy_changed = Signal(bool, str)                             # busy, status_msg

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._queue: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._active_gen = 0
        self._stopping = False
        self._elements: dict[int, Any] = {}
        self._next_el_id = 0

    def _register_el(self, el: Any) -> int:
        self._next_el_id += 1
        self._elements[self._next_el_id] = el
        return self._next_el_id

    def current_generation(self) -> int:
        return self._active_gen

    def bump_generation(self) -> int:
        self._active_gen += 1
        # Esvazia tarefas antigas pendentes na fila
        while True:
            try:
                self._queue.get_nowait()
                self._queue.task_done()
            except queue.Empty:
                break
        return self._active_gen

    def enqueue(self, task: dict[str, Any]) -> None:
        self._queue.put(task)

    def stop(self) -> None:
        self._stopping = True
        self.bump_generation()
        self._queue.put({"kind": "clear", "gen": self._active_gen})
        self._queue.put(None)
        self.wait(1500)

    def run(self) -> None:
        pythoncom = None
        com_inited = False
        if sys.platform == "win32":
            _ensure_com_mta_usage()
            try:
                import pythoncom as _pythoncom
                pythoncom = _pythoncom
                pythoncom.CoInitializeEx(pythoncom.COINIT_MULTITHREADED)
                com_inited = True
            except Exception:
                pythoncom = None

        try:
            while not self._stopping:
                task = self._queue.get()
                try:
                    if task is None or self._stopping:
                        break
                    kind = task["kind"]
                    if kind == "clear":
                        self._elements.clear()
                        continue

                    gen = int(task.get("gen", 0))
                    if gen != self._active_gen:
                        continue
                    is_canceled = lambda g=gen: self._stopping or g != self._active_gen

                    if kind == "load_root":
                        self.busy_changed.emit(True, f"Carregando janelas ({task['backend']})...")
                        self._elements.clear()
                        proc_map = _snapshot_process_map()
                        backends = _get_pywinauto_backends()
                        be = task["backend"]
                        if be not in backends:
                            continue
                        root_el = task.get("element_info") or backends[be].element_info_class()
                        root_pid, root_ppid, root_exe = _resolver_pid_ppid(root_el, proc_map)
                        root_meta = {
                            "element": self._register_el(root_el),
                            "label": format_element_label(root_el, be, pid=root_pid),
                            "pid": root_pid,
                            "ppid": root_ppid,
                            "proc_name": root_exe,
                        }
                        depth = int(task.get("eager_depth", 1))
                        pid_filtro = task.get("pid_filter")
                        repassar_ppid = bool(task.get("repassar_ppid", True))
                        nodes = (
                            _collect_subtree(
                                root_el,
                                be,
                                depth - 1,
                                is_canceled,
                                [0],
                                proc_map=proc_map,
                                register_el=self._register_el,
                                pid_filter=pid_filtro,
                                repassar_ppid=repassar_ppid,
                            )
                            if depth > 0
                            else None
                        )
                        if not is_canceled():
                            self.root_loaded.emit(gen, be, root_meta, nodes, proc_map)

                    elif kind == "load_children":
                        self.busy_changed.emit(True, "Consultando elementos filhos...")
                        el = task.get("element_info")
                        if el is None and "el_id" in task:
                            el = self._elements.get(int(task["el_id"]))
                        if el is None:
                            continue
                        proc_map = _snapshot_process_map()
                        cnt = [0]
                        nodes = _collect_subtree(
                            el,
                            task["backend"],
                            int(task.get("depth", 0)),
                            is_canceled,
                            cnt,
                            proc_map=proc_map,
                            register_el=self._register_el,
                        )
                        if not is_canceled():
                            self.children_loaded.emit(
                                gen,
                                int(task["item_id"]),
                                nodes,
                                cnt[0] >= _MAX_SUBTREE_NODES,
                                proc_map,
                            )

                    elif kind == "load_props":
                        self.busy_changed.emit(True, "Lendo propriedades do controle...")
                        el = task.get("element_info")
                        if el is None and "el_id" in task:
                            el = self._elements.get(int(task["el_id"]))
                        if el is None:
                            continue
                        proc_map = _snapshot_process_map()
                        be = task["backend"]
                        props = extract_element_properties(el, be, proc_map=proc_map)
                        locator = build_pywinauto_locator(el, be)
                        if not is_canceled():
                            self.props_loaded.emit(
                                gen,
                                int(task["item_id"]),
                                task.get("el_id"),
                                props,
                                locator,
                                proc_map,
                            )

                    elif kind == "run_action":
                        acao = str(task.get("acao") or "")
                        texto = str(task.get("texto") or "")
                        self.busy_changed.emit(True, f"Executando {acao}()...")
                        el = task.get("element_info")
                        if el is None and "el_id" in task:
                            el = self._elements.get(int(task["el_id"]))
                        if el is None:
                            raise ValueError("Selecione um controle válido na árvore antes de executar.")
                        res = _executar_acao_controle(el, task["backend"], acao, texto=texto)
                        if not is_canceled():
                            self.action_done.emit(gen, int(task.get("item_id") or 0), acao, texto, res)

                    elif kind == "resolve_capture":
                        self.busy_changed.emit(True, "Localizando janela / controle para Print Screen...")
                        proc_map = _snapshot_process_map()
                        be = task["backend"]
                        el = task.get("element_info")
                        if el is None and "el_id" in task:
                            el = self._elements.get(int(task["el_id"]))
                        pid_filtro = task.get("pid_filter")
                        repassar = bool(task.get("repassar_ppid", True))

                        backends = _get_pywinauto_backends()
                        root_el = task.get("root_element_info")
                        if root_el is None and "root_el_id" in task:
                            root_el = self._elements.get(int(task["root_el_id"]))
                        if root_el is None:
                            root_el = backends[be].element_info_class()

                        target_el = el
                        if target_el is None and pid_filtro is not None:
                            try:
                                for win_el in root_el.children():
                                    w_pid, w_ppid, _ = _resolver_pid_ppid(win_el, proc_map)
                                    if w_pid == pid_filtro or (repassar and w_ppid == pid_filtro):
                                        if _extrair_rect_tupla(win_el) is not None:
                                            target_el = win_el
                                            break
                            except Exception:
                                pass
                        if target_el is None:
                            raise ValueError(
                                "Nenhum controle selecionado ou janela visível encontrada para o PID informado."
                            )

                        ctrl_rect = _extrair_rect_tupla(target_el)
                        pid, ppid, exe = _resolver_pid_ppid(target_el, proc_map)
                        if pid is None and pid_filtro is not None:
                            pid = int(pid_filtro)
                        win_rect = None
                        hwnd = _safe_int_attr(target_el, "handle")

                        # Busca a janela de topo do mesmo process_id (ou que contenha o controle)
                        try:
                            for top_el in root_el.children():
                                t_pid, _, _ = _resolver_pid_ppid(top_el, proc_map)
                                t_rect = _extrair_rect_tupla(top_el)
                                if t_rect is None:
                                    continue
                                if pid is not None and t_pid == pid:
                                    if ctrl_rect is None or (
                                        t_rect[0] <= ctrl_rect[0]
                                        and t_rect[1] <= ctrl_rect[1]
                                        and t_rect[2] >= ctrl_rect[2]
                                        and t_rect[3] >= ctrl_rect[3]
                                    ):
                                        win_rect = t_rect
                                        hwnd = _safe_int_attr(top_el, "handle") or hwnd
                                        break
                                    if win_rect is None:
                                        win_rect = t_rect
                                        hwnd = hwnd or _safe_int_attr(top_el, "handle")
                        except Exception:
                            pass

                        if not hwnd and pid is not None:
                            hwnd = _encontrar_hwnd_por_pid(pid)

                        if win_rect is None:
                            win_rect = ctrl_rect
                        if win_rect is None:
                            raise ValueError("O controle selecionado não possui coordenadas (rectangle) válidas.")

                        info = {
                            "pid": pid,
                            "ppid": ppid,
                            "exe": exe,
                            "label": format_element_label(target_el, be, pid=pid),
                            "win_rect": win_rect,
                            "ctrl_rect": ctrl_rect,
                            "hwnd": hwnd,
                        }
                        if not is_canceled():
                            self.capture_ready.emit(gen, info)

                except Exception as exc:
                    if task and int(task.get("gen", 0)) == self._active_gen:
                        self.task_error.emit(int(task.get("gen", 0)), str(exc))
                finally:
                    self._queue.task_done()
                    if self._queue.empty() and not self._stopping:
                        self.busy_changed.emit(False, "")
        finally:
            self._elements.clear()
            if com_inited and pythoncom is not None:
                try:
                    pythoncom.CoUninitialize()
                except Exception:
                    pass


class PropertyTableModel(QAbstractTableModel):
    """Modelo tabular PySide6 para exibir pares (Propriedade, Valor) de um controle."""

    HEADER_LABELS = ("Property", "Value")

    def __init__(self, rows: list[tuple[str, str]] | list[list[str]] | None = None, parent: QWidget | None = None):
        super().__init__(parent)
        self._rows: list[tuple[str, str]] = [
            (str(r[0]), str(r[1])) for r in (rows or []) if len(r) >= 2
        ]

    def set_rows(self, rows: list[tuple[str, str]] | None) -> None:
        self.beginResetModel()
        self._rows = [(str(r[0]), str(r[1])) for r in (rows or []) if len(r) >= 2]
        self.endResetModel()

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self.HEADER_LABELS)

    def data(self, index: QModelIndex, role: int = Qt.DisplayRole) -> Any:
        if not index.isValid():
            return None
        row, col = index.row(), index.column()
        if row < 0 or row >= len(self._rows) or col not in (0, 1):
            return None
        if role in (Qt.DisplayRole, Qt.ToolTipRole):
            return self._rows[row][col]
        return None

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.DisplayRole,
    ) -> Any:
        if role == Qt.DisplayRole and orientation == Qt.Horizontal:
            if 0 <= section < len(self.HEADER_LABELS):
                return self.HEADER_LABELS[section]
        return None


class ElementTreeModel(QStandardItemModel):
    """Modelo hierárquico PySide6 com preenchimento assíncrono/sob demanda."""

    def __init__(
        self,
        root_element_info: Any,
        backend_name: str,
        root_meta: dict[str, Any] | None = None,
        initial_nodes: list[dict[str, Any]] | None = None,
        eager_depth: int = 0,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self.backend_name = backend_name
        self.setHorizontalHeaderLabels(["Controls"])
        self._items_by_id: dict[int, QStandardItem] = {}
        self._next_uid = 0

        if root_meta is not None:
            root_item = self._create_item(
                root_meta["element"],
                root_meta["label"],
                add_placeholder=(initial_nodes is None),
                pid=root_meta.get("pid"),
                ppid=root_meta.get("ppid"),
                proc_name=root_meta.get("proc_name", ""),
            )
            self.invisibleRootItem().appendRow(root_item)
            if initial_nodes is not None:
                self.apply_collected_children(root_item, initial_nodes)
            return

        if root_element_info is None:
            return

        r_pid, r_ppid, r_exe = _resolver_pid_ppid(root_element_info)
        label = format_element_label(root_element_info, backend_name, pid=r_pid)
        root_item = self._create_item(
            root_element_info,
            label,
            add_placeholder=(initial_nodes is None),
            pid=r_pid,
            ppid=r_ppid,
            proc_name=r_exe,
        )
        self.invisibleRootItem().appendRow(root_item)

        if initial_nodes is not None:
            self.apply_collected_children(root_item, initial_nodes)
        elif eager_depth > 0:
            self.load_children(root_item, remaining_depth=eager_depth - 1)

    def _create_item(
        self,
        element_info: Any,
        label: str,
        add_placeholder: bool = True,
        pid: int | None = None,
        ppid: int | None = None,
        proc_name: str = "",
    ) -> QStandardItem:
        self._next_uid += 1
        uid = self._next_uid
        item = QStandardItem(label)
        item.setEditable(False)
        item.setData(element_info, _ROLE_ELEMENT)
        item.setData(False, _ROLE_LOADED)
        item.setData(False, _ROLE_PLACEHOLDER)
        item.setData(uid, _ROLE_UID)
        item.setData(pid, _ROLE_PID)
        item.setData(ppid, _ROLE_PPID)
        item.setData(proc_name, _ROLE_PROC_NAME)
        self._items_by_id[uid] = item
        if add_placeholder:
            self._append_placeholder(item)
        return item

    def item_uid(self, item: QStandardItem | None) -> int:
        return int(item.data(_ROLE_UID) or 0) if item is not None else 0

    def _append_placeholder(self, item: QStandardItem) -> None:
        placeholder = QStandardItem("Carregando filhos...")
        placeholder.setEditable(False)
        placeholder.setEnabled(False)
        placeholder.setData(True, _ROLE_PLACEHOLDER)
        item.appendRow(placeholder)

    def item_by_id(self, item_id: int) -> QStandardItem | None:
        return self._items_by_id.get(item_id)

    def get_element_info(self, item: QStandardItem | None) -> Any:
        return item.data(_ROLE_ELEMENT) if item is not None else None

    def get_properties(self, item: QStandardItem | None) -> list[tuple[str, str]]:
        if item is None or item.data(_ROLE_PLACEHOLDER):
            return []
        cached = item.data(_ROLE_PROPS)
        if cached is not None:
            return cached
        el = item.data(_ROLE_ELEMENT)
        props = extract_element_properties(el, self.backend_name) if el is not None else []
        item.setData(props, _ROLE_PROPS)
        return props

    def apply_collected_children(self, parent_item: QStandardItem, nodes: list[dict[str, Any]]) -> int:
        """Aplica nós coletados em thread auxiliar na árvore Qt sem travar a UI."""
        if parent_item is None:
            return 0
        parent_item.removeRows(0, parent_item.rowCount())
        parent_item.setData(True, _ROLE_LOADED)

        for node in nodes:
            sub = node.get("children")
            child_item = self._create_item(
                node["element"],
                node["label"],
                add_placeholder=(sub is None),
                pid=node.get("pid"),
                ppid=node.get("ppid"),
                proc_name=node.get("proc_name", ""),
            )
            parent_item.appendRow(child_item)
            if sub is not None:
                self.apply_collected_children(child_item, sub)
        return len(nodes)

    def load_children(self, parent_item: QStandardItem, remaining_depth: int = 0) -> int:
        """Carga síncrona auxiliar (útil para testes unitários ou chamadas explícitas)."""
        if parent_item is None or parent_item.data(_ROLE_PLACEHOLDER):
            return 0
        if parent_item.data(_ROLE_LOADED):
            if remaining_depth > 0:
                for row_idx in range(parent_item.rowCount()):
                    self.load_children(parent_item.child(row_idx, 0), remaining_depth=remaining_depth - 1)
            return parent_item.rowCount()

        element_info = parent_item.data(_ROLE_ELEMENT)
        if element_info is None:
            parent_item.removeRows(0, parent_item.rowCount())
            parent_item.setData(True, _ROLE_LOADED)
            return 0

        nodes = _collect_subtree(
            element_info,
            self.backend_name,
            remaining_depth,
            lambda: False,
            [0],
        )
        return self.apply_collected_children(parent_item, nodes)


def _pid_combina_filtro(
    node_pid: Any,
    node_ppid: Any,
    pid_filter: int | None,
    repassar_ppid: bool = True,
    proc_map: dict[int, tuple[int, str]] | None = None,
) -> bool:
    """Verifica se `node_pid`/`node_ppid` (ou sua cadeia de ancestrais no SO) corresponde a `pid_filter`."""
    if pid_filter is None:
        return True
    alvo = int(pid_filter)
    if node_pid is not None and int(node_pid) == alvo:
        return True
    if not repassar_ppid:
        return False
    if node_ppid is not None and int(node_ppid) == alvo:
        return True
    if node_pid is not None and proc_map:
        cur = int(node_pid)
        vistos: set[int] = set()
        for _ in range(8):
            if cur in vistos or cur not in proc_map:
                break
            vistos.add(cur)
            pai = proc_map[cur][0]
            if pai == alvo:
                return True
            if pai <= 0 or pai == cur:
                break
            cur = pai
    return False


def _assinatura_janelas_pid(
    pid_filter: int | None,
    repassar_ppid: bool,
    proc_map: dict[int, tuple[int, str]] | None,
) -> tuple[tuple[int, str, int], ...]:
    """Snapshot leve via Win32 EnumWindows/EnumChildWindows (sem COM/UIA) para detectar novas telas do PID."""
    if sys.platform != "win32" or pid_filter is None:
        return ()
    try:
        user32 = ctypes.windll.user32
        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
        assinatura: list[tuple[int, str, int]] = []

        def _enum_top(hwnd, _lp):
            if not user32.IsWindowVisible(hwnd):
                return True
            win_pid = ctypes.c_ulong()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(win_pid))
            w_pid = int(win_pid.value)
            w_ppid = proc_map[w_pid][0] if (proc_map and w_pid in proc_map) else None
            if not _pid_combina_filtro(w_pid, w_ppid, pid_filter, repassar_ppid, proc_map):
                return True
            buf = ctypes.create_unicode_buffer(128)
            user32.GetWindowTextW(hwnd, buf, 128)
            cnt = [0]

            def _enum_child(ch, _lp2):
                if user32.IsWindowVisible(ch):
                    cnt[0] += 1
                return True

            user32.EnumChildWindows(hwnd, WNDENUMPROC(_enum_child), 0)
            assinatura.append((int(hwnd), buf.value, cnt[0]))
            return True

        user32.EnumWindows(WNDENUMPROC(_enum_top), 0)
        assinatura.sort()
        return tuple(assinatura)
    except Exception:
        return ()


class ControlFilterProxyModel(QSortFilterProxyModel):
    """Filtro recursivo por texto e por process_id (com repasse opcional para parent_process_id)."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setRecursiveFilteringEnabled(True)
        self.setFilterCaseSensitivity(Qt.CaseInsensitive)
        self._pid_filter: int | None = None
        self._repassar_ppid: bool = True
        self._proc_map: dict[int, tuple[int, str]] = {}

    def set_proc_map(self, proc_map: dict[int, tuple[int, str]] | None) -> None:
        if proc_map is not None:
            self._proc_map = dict(proc_map)

    def set_pid_filter(self, pid: int | None, repassar_ppid: bool | None = None) -> None:
        self._pid_filter = pid
        if repassar_ppid is not None:
            self._repassar_ppid = bool(repassar_ppid)
        self.invalidateFilter()

    def _pid_combina(self, node_pid: Any, node_ppid: Any) -> bool:
        return _pid_combina_filtro(
            node_pid,
            node_ppid,
            self._pid_filter,
            repassar_ppid=self._repassar_ppid,
            proc_map=self._proc_map,
        )

    def filterAcceptsRow(self, source_row: int, source_parent: QModelIndex) -> bool:
        if not super().filterAcceptsRow(source_row, source_parent):
            return False
        if self._pid_filter is None:
            return True
        model = self.sourceModel()
        if model is None:
            return True
        idx = model.index(source_row, 0, source_parent)
        if not idx.isValid():
            return False
        if model.data(idx, _ROLE_PLACEHOLDER):
            if source_parent.isValid():
                return self._pid_combina(
                    model.data(source_parent, _ROLE_PID),
                    model.data(source_parent, _ROLE_PPID),
                )
            return False
        return self._pid_combina(model.data(idx, _ROLE_PID), model.data(idx, _ROLE_PPID))


class HistoricoUsadosWidget(QWidget):
    """Widget com tabela e script Python acumulado das ações e capturas executadas."""

    def __init__(self, registros: list[dict[str, str]], limpar_cb, parent: QWidget | None = None):
        super().__init__(parent)
        self._registros = registros
        self._limpar_cb = limpar_cb
        self._setup_ui()

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(6)

        self.tbl = QTableWidget(0, 6)
        self.tbl.setHorizontalHeaderLabels([
            "Hora",
            "Função / Ação",
            "Controle",
            "PID / Parent PID",
            "Código Python",
            "Resultado",
        ])
        self.tbl.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tbl.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tbl.setAlternatingRowColors(True)
        self.tbl.verticalHeader().setVisible(False)
        hh = self.tbl.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(4, QHeaderView.Stretch)
        hh.setSectionResizeMode(5, QHeaderView.ResizeToContents)
        layout.addWidget(self.tbl, stretch=1)

        layout.addWidget(QLabel("Script Python acumulado (ordem cronológica de execução):"))
        self.ed_script = QPlainTextEdit()
        self.ed_script.setReadOnly(True)
        self.ed_script.setFont(QFont("Consolas", 9))
        self.ed_script.setMaximumHeight(150)
        layout.addWidget(self.ed_script)

        self.bot_bar = QHBoxLayout()
        btn_copiar_script = QPushButton("Copiar Script Python")
        btn_copiar_script.setObjectName("PrimaryBtn")
        btn_copiar_script.clicked.connect(lambda: QApplication.clipboard().setText(self.ed_script.toPlainText()))
        btn_copiar_linha = QPushButton("Copiar Linha Selecionada")
        btn_copiar_linha.clicked.connect(self._copiar_linha)
        btn_limpar_hist = QPushButton("Limpar Histórico")
        btn_limpar_hist.setObjectName("InjectBtn")
        btn_limpar_hist.clicked.connect(self._limpar)

        self.bot_bar.addWidget(btn_copiar_script)
        self.bot_bar.addWidget(btn_copiar_linha)
        self.bot_bar.addWidget(btn_limpar_hist)
        self.bot_bar.addStretch()
        layout.addLayout(self.bot_bar)

        self._popular()

    def _popular(self) -> None:
        self.tbl.setRowCount(0)
        linhas_py: list[str] = []
        for idx, reg in enumerate(self._registros):
            self.tbl.insertRow(idx)
            pid_txt = f"{reg.get('pid') or '-'} / {reg.get('ppid') or '-'}"
            self.tbl.setItem(idx, 0, QTableWidgetItem(reg.get("hora", "")))
            self.tbl.setItem(idx, 1, QTableWidgetItem(reg.get("acao", "")))
            self.tbl.setItem(idx, 2, QTableWidgetItem(reg.get("controle", "")))
            self.tbl.setItem(idx, 3, QTableWidgetItem(pid_txt))
            self.tbl.setItem(idx, 4, QTableWidgetItem(reg.get("codigo", "")))
            self.tbl.setItem(idx, 5, QTableWidgetItem(reg.get("resultado", "")))
            if reg.get("codigo"):
                linhas_py.append(reg["codigo"])
        self.ed_script.setPlainText("\n".join(reversed(linhas_py)))

    def _copiar_linha(self) -> None:
        r = self.tbl.currentRow()
        if r >= 0 and self.tbl.item(r, 4):
            QApplication.clipboard().setText(self.tbl.item(r, 4).text())

    def _limpar(self) -> None:
        self._limpar_cb()
        self._popular()


class HistoricoUsadosDialog(QDialog):
    """Wrapper em diálogo opcional para compatibilidade externa."""

    def __init__(self, registros: list[dict[str, str]], limpar_cb, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("Histórico de Controles e Funções Usadas")
        self.resize(980, 560)
        layout = QVBoxLayout(self)
        self.widget = HistoricoUsadosWidget(registros, limpar_cb=limpar_cb, parent=self)
        layout.addWidget(self.widget)
        btn_fechar = QPushButton("Fechar")
        btn_fechar.clicked.connect(self.accept)
        self.widget.bot_bar.addWidget(btn_fechar)
        self.tbl = self.widget.tbl
        self.ed_script = self.widget.ed_script

    def _popular(self) -> None:
        self.widget._popular()


class WinAutoInspectWindow(QMainWindow):
    """Janela principal PySide6 para inspeção assíncrona de controles desktop via pywinauto."""

    def __init__(self, parent: QWidget | None = None, auto_load: bool = True):
        super().__init__(parent)
        self.setMinimumSize(960, 640)
        self.resize(1220, 780)
        self.setLocale(QLocale(QLocale.English, QLocale.UnitedStates))
        self.setWindowTitle(QCoreApplication.translate("MainWindow", "PyInspect (PySide6)"))

        self.settings = QSettings("py_inspect", "MainWindow")
        self._tema_atual = str(self.settings.value("Tema", "dark") or "dark")
        if self._tema_atual not in ("dark", "light"):
            self._tema_atual = "dark"

        self.tree_model: ElementTreeModel | None = None
        self.proxy_model = ControlFilterProxyModel(self)
        self.table_model = PropertyTableModel([], self)
        self._elemento_selecionado: Any = None
        self._item_selecionado_uid: int = 0
        self._proc_map: dict[int, tuple[int, str]] = {}
        self._historico_usados: list[dict[str, str]] = []
        self._ultimo_preview_pixmap: QPixmap | None = None
        self._ultimo_preview_raw_pixmap: QPixmap | None = None
        self._ultimo_preview_info: dict[str, Any] | None = None
        self._grab_rect_fn = None
        self._focus_hwnd_fn = None
        self._restore_self_fn = None
        self._capture_focus_delay_ms: int = 280
        self._suppress_expand_signal = False
        self._expandir_apos_carga: set[int] = set()
        self._ultimo_pid_sig: tuple[Any, ...] = ()
        self._pid_watch_timer = QTimer(self)
        self._pid_watch_timer.setInterval(1400)
        self._pid_watch_timer.timeout.connect(self._verificar_novas_telas_pid)

        self._worker = _UiaTaskWorker(self)
        self._worker.root_loaded.connect(self._on_root_loaded)
        self._worker.children_loaded.connect(self._on_children_loaded)
        self._worker.props_loaded.connect(self._on_props_loaded)
        self._worker.action_done.connect(self._on_action_done)
        self._worker.capture_ready.connect(self._on_capture_ready)
        self._worker.task_error.connect(self._on_task_error)
        self._worker.busy_changed.connect(self._on_busy_changed)
        self._worker.start()

        self._setup_ui()
        self._restaurar_geometria()
        self.aplicar_tema(self._tema_atual, salvar=False)

        default_be = _default_backend()
        idx_default = self.combo_backend.findText(default_be)
        if idx_default >= 0:
            self.combo_backend.setCurrentIndex(idx_default)

        if auto_load:
            self.statusBar().showMessage("Carregando controles em segundo plano...")
            QTimer.singleShot(50, lambda: self.carregar_backend(self.combo_backend.currentText()))

    def _setup_ui(self) -> None:
        central = QWidget(self)
        self.setCentralWidget(central)
        root_layout = QVBoxLayout(central)
        root_layout.setContentsMargins(10, 10, 10, 10)
        root_layout.setSpacing(8)

        # Barra superior
        top_bar = QHBoxLayout()
        top_bar.addWidget(QLabel("Backend:"))

        self.combo_backend = QComboBox()
        self.combo_backend.setMinimumWidth(100)
        iniciais = ("atspi",) if sys.platform.startswith("linux") else ("uia", "win32")
        for be_name in iniciais:
            self.combo_backend.addItem(be_name)
        self.combo_backend.textActivated.connect(self.carregar_backend)
        top_bar.addWidget(self.combo_backend)

        top_bar.addWidget(QLabel("Filtrar:"))
        self.ed_filtro = QLineEdit()
        self.ed_filtro.setPlaceholderText("Filtrar controles já expandidos por nome ou tipo...")
        self.ed_filtro.setClearButtonEnabled(True)
        self.ed_filtro.textChanged.connect(self._ao_alterar_filtro)
        top_bar.addWidget(self.ed_filtro, stretch=1)

        self.btn_recarregar = QPushButton("Recarregar (F5)")
        self.btn_recarregar.setObjectName("PrimaryBtn")
        self.btn_recarregar.clicked.connect(lambda: self.carregar_backend(self.combo_backend.currentText()))
        top_bar.addWidget(self.btn_recarregar)

        self.btn_expandir_sub = QPushButton("Expandir (+2)")
        self.btn_expandir_sub.clicked.connect(self.expandir_subarvore_selecionada)
        top_bar.addWidget(self.btn_expandir_sub)

        self.btn_cancelar = QPushButton("Cancelar")
        self.btn_cancelar.setEnabled(False)
        self.btn_cancelar.clicked.connect(self.cancelar_tarefas)
        top_bar.addWidget(self.btn_cancelar)

        self.btn_limpar_tela = QPushButton("Limpar Tela")
        self.btn_limpar_tela.setObjectName("InjectBtn")
        self.btn_limpar_tela.setToolTip("Cancela tarefas pendentes e limpa árvore, filtros, propriedades e locator")
        self.btn_limpar_tela.clicked.connect(self.limpar_tela)
        top_bar.addWidget(self.btn_limpar_tela)

        self.btn_copiar_locator = QPushButton("Copiar Locator")
        self.btn_copiar_locator.setObjectName("SuccessBtn")
        self.btn_copiar_locator.clicked.connect(self.copiar_locator)
        top_bar.addWidget(self.btn_copiar_locator)

        top_bar.addWidget(QLabel("Tema:"))
        self.combo_tema = QComboBox()
        self.combo_tema.addItem("Escuro", "dark")
        self.combo_tema.addItem("Claro", "light")
        self.combo_tema.setCurrentIndex(1 if self._tema_atual == "light" else 0)
        self.combo_tema.currentIndexChanged.connect(
            lambda: self.aplicar_tema(str(self.combo_tema.currentData() or "dark"))
        )
        top_bar.addWidget(self.combo_tema)

        self.progress = QProgressBar()
        self.progress.setFixedWidth(110)
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        top_bar.addWidget(self.progress)

        root_layout.addLayout(top_bar)

        # Barra de Filtro por process_id e Repasse para parent_process_id
        pid_bar = QHBoxLayout()
        pid_bar.addWidget(QLabel("process_id (PID):"))

        self.ed_pid_filter = QLineEdit()
        self.ed_pid_filter.setMaximumWidth(150)
        self.ed_pid_filter.setValidator(QIntValidator(0, 2147483647, self))
        self.ed_pid_filter.setPlaceholderText("Ex: 1234")
        self.ed_pid_filter.setClearButtonEnabled(True)
        self.ed_pid_filter.textChanged.connect(self._ao_alterar_pid_filtro)
        pid_bar.addWidget(self.ed_pid_filter)

        self.chk_repassar_ppid = QCheckBox("Repassar parent_process_id")
        self.chk_repassar_ppid.setChecked(True)
        self.chk_repassar_ppid.setToolTip(
            "Inclui controles de processos filhos cujo parent_process_id corresponde ao PID filtrado"
        )
        self.chk_repassar_ppid.toggled.connect(self._ao_alterar_pid_filtro)
        pid_bar.addWidget(self.chk_repassar_ppid)

        self.chk_auto_atualizar_pid = QCheckBox("Auto-atualizar telas")
        self.chk_auto_atualizar_pid.setChecked(True)
        self.chk_auto_atualizar_pid.setToolTip(
            "Quando o filtro de PID estiver ativo, detecta novas janelas/telas do processo e recarrega os novos campos"
        )
        self.chk_auto_atualizar_pid.toggled.connect(self._ao_alterar_pid_filtro)
        pid_bar.addWidget(self.chk_auto_atualizar_pid)

        self.btn_usar_pid = QPushButton("Filtrar PID Selecionado")
        self.btn_usar_pid.clicked.connect(self.aplicar_pid_selecionado)
        pid_bar.addWidget(self.btn_usar_pid)

        self.btn_repassar_ppid = QPushButton("Repassar -> parent_process_id")
        self.btn_repassar_ppid.setObjectName("PrimaryBtn")
        self.btn_repassar_ppid.setToolTip(
            "Repassa o filtro para o parent_process_id do controle selecionado (ou do PID atual)"
        )
        self.btn_repassar_ppid.clicked.connect(self.repassar_para_parent_process_id)
        pid_bar.addWidget(self.btn_repassar_ppid)

        self.btn_print_pid = QPushButton("Preview Print (PID)")
        self.btn_print_pid.setObjectName("SuccessBtn")
        self.btn_print_pid.setToolTip("Tira print screen da janela/localização do controle no process_id ativo")
        self.btn_print_pid.clicked.connect(self.capturar_preview_pid)
        pid_bar.addWidget(self.btn_print_pid)

        self.lbl_pid_info = QLabel("PID ativo: Todos")
        pid_bar.addWidget(self.lbl_pid_info, stretch=1)

        root_layout.addLayout(pid_bar)

        # Área principal: Árvore (esquerda) + Propriedades & Locator (direita)
        splitter = QSplitter(Qt.Horizontal)

        self.tree_view = QTreeView()
        self.tree_view.setModel(self.proxy_model)
        self.tree_view.setAlternatingRowColors(True)
        self.tree_view.setUniformRowHeights(True)
        self.tree_view.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tree_view.expanded.connect(self._ao_expandir_indice)
        self.tree_view.clicked.connect(self._ao_clicar_controle)

        self.right_tabs = QTabWidget()

        # --- Sub-aba 1: Propriedades & Ações Básicas ---
        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)
        right_layout.setContentsMargins(4, 4, 4, 4)
        right_layout.setSpacing(6)

        self.lbl_selecionado = QLabel("Selecione um controle na árvore para inspecionar suas propriedades.")
        self.lbl_selecionado.setWordWrap(True)
        right_layout.addWidget(self.lbl_selecionado)

        self.table_view = QTableView()
        self.table_view.setModel(self.table_model)
        self.table_view.setAlternatingRowColors(True)
        self.table_view.setWordWrap(True)
        self.table_view.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table_view.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table_view.verticalHeader().setVisible(False)
        hh = self.table_view.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.Stretch)
        self.table_view.doubleClicked.connect(self._ao_duplo_clique_prop)
        right_layout.addWidget(self.table_view, stretch=1)

        grp_acoes = QGroupBox("Funções Básicas no Controle Selecionado")
        acoes_vlayout = QVBoxLayout(grp_acoes)
        acoes_row1 = QHBoxLayout()
        acoes_row2 = QHBoxLayout()

        self.btn_act_window_text = QPushButton("window_text()")
        self.btn_act_window_text.clicked.connect(lambda: self.executar_acao_selecionada("window_text"))
        self.btn_act_get_text = QPushButton("get_text()")
        self.btn_act_get_text.setToolTip("Lê o texto/valor do controle (get_value / ValuePattern / text_block / window_text)")
        self.btn_act_get_text.clicked.connect(lambda: self.executar_acao_selecionada("get_text"))
        self.btn_act_click = QPushButton("click()")
        self.btn_act_click.setObjectName("PrimaryBtn")
        self.btn_act_click.clicked.connect(lambda: self.executar_acao_selecionada("click"))
        self.btn_act_clique_direito = QPushButton("clique_direito()")
        self.btn_act_clique_direito.setObjectName("PrimaryBtn")
        self.btn_act_clique_direito.setToolTip("Executa clique com o botão direito (right_click / right_click_input)")
        self.btn_act_clique_direito.clicked.connect(lambda: self.executar_acao_selecionada("clique_direito"))
        self.btn_act_set_focus = QPushButton("set_focus()")
        self.btn_act_set_focus.clicked.connect(lambda: self.executar_acao_selecionada("set_focus"))

        acoes_row1.addWidget(self.btn_act_window_text)
        acoes_row1.addWidget(self.btn_act_get_text)
        acoes_row1.addWidget(self.btn_act_click)
        acoes_row1.addWidget(self.btn_act_clique_direito)
        acoes_row1.addWidget(self.btn_act_set_focus)
        acoes_row1.addStretch()

        self.ed_acao_texto = QLineEdit()
        self.ed_acao_texto.setPlaceholderText("Texto para set_text()...")
        self.ed_acao_texto.returnPressed.connect(lambda: self.executar_acao_selecionada("set_text"))

        self.btn_act_set_text = QPushButton("set_text()")
        self.btn_act_set_text.setObjectName("InjectBtn")
        self.btn_act_set_text.clicked.connect(lambda: self.executar_acao_selecionada("set_text"))

        self.btn_act_cascade = QPushButton("Script Cascade")
        self.btn_act_cascade.setObjectName("SuccessBtn")
        self.btn_act_cascade.setToolTip(
            "Gera script Python rápido em cascata desde a janela principal até o controle/botão selecionado e copia"
        )
        self.btn_act_cascade.clicked.connect(lambda: self.executar_acao_selecionada("cascade"))

        acoes_row2.addWidget(self.ed_acao_texto, stretch=1)
        acoes_row2.addWidget(self.btn_act_set_text)
        acoes_row2.addWidget(self.btn_act_cascade)
        acoes_vlayout.addLayout(acoes_row1)
        acoes_vlayout.addLayout(acoes_row2)

        self.lbl_acao_resultado = QLabel("Retorno da função: -")
        self.lbl_acao_resultado.setWordWrap(True)
        self.lbl_acao_resultado.setTextInteractionFlags(Qt.TextSelectableByMouse)
        acoes_vlayout.addWidget(self.lbl_acao_resultado)
        right_layout.addWidget(grp_acoes)

        right_layout.addWidget(QLabel("Locator sugerido (pywinauto):"))
        self.ed_locator = QPlainTextEdit()
        self.ed_locator.setReadOnly(True)
        self.ed_locator.setFont(QFont("Consolas", 10))
        self.ed_locator.setMaximumHeight(74)
        right_layout.addWidget(self.ed_locator)

        self.right_tabs.addTab(right_panel, "Propriedades & Ações")

        # --- Sub-aba 2: Preview / Print Screen da Localização no process_id ---
        preview_panel = QWidget()
        prev_layout = QVBoxLayout(preview_panel)
        prev_layout.setContentsMargins(6, 6, 6, 6)
        prev_layout.setSpacing(6)

        prev_bar = QHBoxLayout()
        btn_cap_prev = QPushButton("Capturar Print (PID / Localização)")
        btn_cap_prev.setObjectName("PrimaryBtn")
        btn_cap_prev.clicked.connect(self.capturar_preview_pid)

        self.btn_salvar_print = QPushButton("Salvar PNG...")
        self.btn_salvar_print.setObjectName("SuccessBtn")
        self.btn_salvar_print.setEnabled(False)
        self.btn_salvar_print.clicked.connect(self.salvar_preview_png)

        self.btn_copiar_print = QPushButton("Copiar Imagem")
        self.btn_copiar_print.setEnabled(False)
        self.btn_copiar_print.clicked.connect(self.copiar_preview_imagem)

        prev_bar.addWidget(btn_cap_prev)
        prev_bar.addStretch()
        prev_bar.addWidget(self.btn_salvar_print)
        prev_bar.addWidget(self.btn_copiar_print)
        prev_layout.addLayout(prev_bar)

        prev_flags_bar = QHBoxLayout()
        self.chk_destacar_ctrl = QCheckBox("Destacar controle (quadrado)")
        self.chk_destacar_ctrl.setChecked(True)
        self.chk_destacar_ctrl.toggled.connect(self._ao_alterar_flags_preview)

        self.chk_desc_pid = QCheckBox("Exibir descrição PID no quadrado")
        self.chk_desc_pid.setToolTip(
            "Quando marcado, exibe a etiqueta com PID e coordenadas sobre o retângulo destacado."
        )
        self.chk_desc_pid.setChecked(False)
        self.chk_desc_pid.toggled.connect(self._atualizar_render_preview)

        prev_flags_bar.addWidget(self.chk_destacar_ctrl)
        prev_flags_bar.addWidget(self.chk_desc_pid)
        prev_flags_bar.addStretch()
        prev_layout.addLayout(prev_flags_bar)

        self.lbl_preview_info = QLabel("Clique em 'Preview Print (PID)' para capturar a janela e destacar a posição do controle.")
        self.lbl_preview_info.setWordWrap(True)
        prev_layout.addWidget(self.lbl_preview_info)

        prev_scroll = QScrollArea()
        prev_scroll.setContentsMargins(0, 0, 0, 0)
        prev_scroll.setWidgetResizable(True)
        self.lbl_preview_img = QLabel("Nenhuma captura realizada ainda.")
        self.lbl_preview_img.setContentsMargins(0, 0, 0, 0)
        self.lbl_preview_img.setAlignment(Qt.AlignCenter)
        prev_scroll.setWidget(self.lbl_preview_img)
        prev_layout.addWidget(prev_scroll, stretch=1)

        self.right_tabs.addTab(preview_panel, "Preview / Print Screen (PID)")

        # --- Sub-aba 3: Histórico de Controles e Funções Usadas ---
        self.historico_widget = HistoricoUsadosWidget(
            self._historico_usados,
            limpar_cb=self._limpar_historico,
            parent=self,
        )
        self._tab_historico_idx = self.right_tabs.addTab(self.historico_widget, "Histórico (0)")

        splitter.addWidget(self.tree_view)
        splitter.addWidget(self.right_tabs)
        splitter.setSizes([500, 700])
        root_layout.addWidget(splitter, stretch=1)

        self.statusBar().showMessage("Pronto.")

    def _source_item_from_proxy(self, proxy_index: QModelIndex) -> QStandardItem | None:
        if self.tree_model is None or not proxy_index.isValid():
            return None
        src_idx = self.proxy_model.mapToSource(proxy_index)
        return self.tree_model.itemFromIndex(src_idx)

    def _on_busy_changed(self, busy: bool, msg: str) -> None:
        self.progress.setVisible(busy)
        self.btn_cancelar.setEnabled(busy)
        if msg:
            self.statusBar().showMessage(msg)

    def _on_task_error(self, gen: int, msg: str) -> None:
        if gen != self._worker.current_generation():
            return
        self.lbl_selecionado.setText(f"Erro na consulta: {msg}")
        self.statusBar().showMessage(f"Erro: {msg}", 6000)

    def cancelar_tarefas(self) -> None:
        self._worker.bump_generation()
        self._expandir_apos_carga.clear()
        self.progress.setVisible(False)
        self.btn_cancelar.setEnabled(False)
        self.statusBar().showMessage("Consultas pendentes canceladas.", 3000)

    def limpar_tela(self) -> None:
        """Cancela tarefas em andamento e limpa toda a árvore, propriedades, filtros e locator."""
        self.cancelar_tarefas()
        self._pid_watch_timer.stop()
        self._ultimo_pid_sig = ()
        self._worker.enqueue({"kind": "clear", "gen": self._worker.current_generation()})
        self.ed_filtro.blockSignals(True)
        self.ed_filtro.clear()
        self.ed_filtro.blockSignals(False)
        self.ed_pid_filter.blockSignals(True)
        self.ed_pid_filter.clear()
        self.ed_pid_filter.blockSignals(False)
        self.proxy_model.setFilterFixedString("")
        self.proxy_model.set_pid_filter(None, self.chk_repassar_ppid.isChecked())
        self.proxy_model.setSourceModel(None)
        self.tree_model = None
        self.table_model.set_rows([])
        self._elemento_selecionado = None
        self._item_selecionado_uid = 0
        self.lbl_pid_info.setText("PID ativo: Todos")
        self.lbl_acao_resultado.setText("Retorno da função: -")
        self._ultimo_preview_pixmap = None
        self._ultimo_preview_raw_pixmap = None
        self._ultimo_preview_info = None
        self.lbl_preview_img.setPixmap(QPixmap())
        self.lbl_preview_img.setText("Nenhuma captura realizada ainda.")
        self.lbl_preview_info.setText("Clique em 'Preview Print (PID)' para capturar a janela e destacar a posição do controle.")
        self.btn_salvar_print.setEnabled(False)
        self.btn_copiar_print.setEnabled(False)
        self.ed_locator.clear()
        self.lbl_selecionado.setText("Tela limpa. Clique em 'Recarregar (F5)' para listar os controles novamente.")
        self.statusBar().showMessage("Tela limpa.", 3000)

    def _atualizar_proc_map(self, proc_map: Any) -> None:
        if isinstance(proc_map, dict):
            self._proc_map.update(proc_map)
            self.proxy_model.set_proc_map(self._proc_map)

    def _ao_alterar_pid_filtro(self, *_args) -> None:
        txt = self.ed_pid_filter.text().strip()
        pid_val = int(txt) if txt.isdigit() else None
        repassar = self.chk_repassar_ppid.isChecked()
        self.proxy_model.set_pid_filter(pid_val, repassar_ppid=repassar)
        if pid_val is not None:
            info_pai = self._proc_map.get(pid_val)
            detalhe_pai = f" | parent_process_id={info_pai[0]} ({info_pai[1]})" if info_pai else ""
            modo = "+ filhos (parent_process_id)" if repassar else "exato"
            self.lbl_pid_info.setText(f"Filtro PID={pid_val} [{modo}]{detalhe_pai}")
            self._carregar_filhos_pendentes_pid(pid_val, repassar)
            self._expandir_visiveis_sem_disparar_worker()
            self._ultimo_pid_sig = _assinatura_janelas_pid(pid_val, repassar, self._proc_map)
            if self.chk_auto_atualizar_pid.isChecked():
                if not self._pid_watch_timer.isActive():
                    self._pid_watch_timer.start()
            else:
                self._pid_watch_timer.stop()
        else:
            self._pid_watch_timer.stop()
            self._ultimo_pid_sig = ()
            self.lbl_pid_info.setText("PID ativo: Todos")

    def _carregar_filhos_pendentes_pid(self, pid_val: int, repassar: bool) -> None:
        """Se houver janelas do PID filtrado ainda sem filhos carregados (só placeholder), dispara carga automática."""
        if self.tree_model is None or self.tree_model.rowCount() == 0:
            return
        root_item = self.tree_model.item(0, 0)
        if root_item is None:
            return
        for row_idx in range(root_item.rowCount()):
            child = root_item.child(row_idx, 0)
            if child is None or child.data(_ROLE_PLACEHOLDER):
                continue
            if child.data(_ROLE_LOADED):
                continue
            if _pid_combina_filtro(child.data(_ROLE_PID), child.data(_ROLE_PPID), pid_val, repassar, self._proc_map):
                uid = self.tree_model.item_uid(child)
                self._expandir_apos_carga.add(uid)
                self._enqueue_worker_element_task("load_children", child, {"depth": 2})

    def _verificar_novas_telas_pid(self) -> None:
        if not self.isVisible() or not self.chk_auto_atualizar_pid.isChecked():
            return
        if self.btn_cancelar.isEnabled():
            return
        txt = self.ed_pid_filter.text().strip()
        if not txt.isdigit():
            self._pid_watch_timer.stop()
            return
        pid_val = int(txt)
        repassar = self.chk_repassar_ppid.isChecked()
        proc_map = _snapshot_process_map()
        if proc_map:
            self._atualizar_proc_map(proc_map)
        nova_sig = _assinatura_janelas_pid(pid_val, repassar, self._proc_map)
        if nova_sig != self._ultimo_pid_sig:
            self._ultimo_pid_sig = nova_sig
            self.statusBar().showMessage(f"Nova tela detectada para PID={pid_val} — atualizando controles...", 3000)
            self.carregar_backend(self.combo_backend.currentText())

    def _expandir_visiveis_sem_disparar_worker(self) -> None:
        self._suppress_expand_signal = True
        try:
            self.tree_view.expandAll()
        finally:
            self._suppress_expand_signal = False

    def _obter_pid_ppid_selecionado(self) -> tuple[int | None, int | None, str]:
        if self.tree_model is not None and self._item_selecionado_uid:
            item = self.tree_model.item_by_id(self._item_selecionado_uid)
            if item is not None:
                pid = item.data(_ROLE_PID)
                ppid = item.data(_ROLE_PPID)
                exe = str(item.data(_ROLE_PROC_NAME) or "")
                if ppid is None and pid is not None and int(pid) in self._proc_map:
                    ppid, exe_snap = self._proc_map[int(pid)]
                    exe = exe or exe_snap
                return (
                    int(pid) if pid is not None else None,
                    int(ppid) if ppid is not None else None,
                    exe,
                )
        if self._elemento_selecionado is not None:
            return _resolver_pid_ppid(self._elemento_selecionado, self._proc_map or _snapshot_process_map())
        return None, None, ""

    def aplicar_pid_selecionado(self) -> None:
        pid, ppid, exe = self._obter_pid_ppid_selecionado()
        if pid is None:
            self.statusBar().showMessage("Selecione um controle com process_id válido.", 3000)
            return
        self.ed_pid_filter.setText(str(pid))
        self.statusBar().showMessage(f"Filtro aplicado: process_id={pid} (parent={ppid or '-'} {exe}).", 4000)

    def repassar_para_parent_process_id(self) -> None:
        """Repassa o filtro para o parent_process_id do item selecionado ou do PID já digitado no filtro."""
        if not self._proc_map:
            self._atualizar_proc_map(_snapshot_process_map())
        pid_sel, ppid_sel, exe = self._obter_pid_ppid_selecionado()

        # Se usuário já tem um PID no campo de filtro e clicou de novo, sobe mais um nível (pai do PID filtrado)
        txt_atual = self.ed_pid_filter.text().strip()
        ppid_alvo: int | None = None
        origem_pid: int | None = None

        if txt_atual.isdigit():
            cur_pid = int(txt_atual)
            if pid_sel is not None and cur_pid == pid_sel and ppid_sel is not None:
                ppid_alvo = ppid_sel
                origem_pid = pid_sel
            elif cur_pid in self._proc_map:
                ppid_alvo = self._proc_map[cur_pid][0]
                origem_pid = cur_pid
        if ppid_alvo is None and ppid_sel is not None:
            ppid_alvo = ppid_sel
            origem_pid = pid_sel

        if ppid_alvo is None or ppid_alvo <= 0:
            self.statusBar().showMessage("Não foi possível identificar parent_process_id para repassar.", 3500)
            return

        if not self.chk_repassar_ppid.isChecked():
            self.chk_repassar_ppid.setChecked(True)
        self.ed_pid_filter.setText(str(ppid_alvo))
        self.statusBar().showMessage(
            f"Filtro repassado de process_id={origem_pid} -> parent_process_id={ppid_alvo} ({exe}).",
            4500,
        )

    def carregar_backend(
        self,
        backend_name: str,
        element_info: Any = None,
        eager_depth: int = 1,
        async_load: bool | None = None,
    ) -> None:
        if not backend_name:
            return
        # Por padrão, carga real do Desktop é sempre assíncrona; mocks explícitos podem optar por síncrono
        usar_async = (element_info is None) if async_load is None else async_load
        if not usar_async:
            self._worker.bump_generation()
            self.tree_model = ElementTreeModel(element_info, backend_name, eager_depth=eager_depth, parent=self)
            self.proxy_model.setSourceModel(self.tree_model)
            self.table_model.set_rows([])
            self._elemento_selecionado = None
            self.ed_locator.clear()
            self.lbl_selecionado.setText(f"Backend ativo: {backend_name} — expanda uma janela para inspecionar.")
            root_proxy = self.proxy_model.index(0, 0)
            if root_proxy.isValid():
                self.tree_view.expand(root_proxy)
            return

        gen = self._worker.bump_generation()
        self.table_model.set_rows([])
        self._elemento_selecionado = None
        self.ed_locator.clear()
        txt_pid = self.ed_pid_filter.text().strip()
        pid_filtro = int(txt_pid) if txt_pid.isdigit() else None
        repassar_ppid = self.chk_repassar_ppid.isChecked()
        self.lbl_selecionado.setText(f"Consultando backend '{backend_name}' em segundo plano...")
        self._worker.enqueue({
            "kind": "load_root",
            "gen": gen,
            "backend": backend_name,
            "element_info": element_info,
            "eager_depth": eager_depth,
            "pid_filter": pid_filtro,
            "repassar_ppid": repassar_ppid,
        })

    def _on_root_loaded(self, gen: int, backend_name: str, root_meta: Any, nodes: Any, proc_map: Any) -> None:
        if gen != self._worker.current_generation():
            return
        self._atualizar_proc_map(proc_map)
        try:
            for be_name in _get_pywinauto_backends().keys():
                if self.combo_backend.findText(be_name) < 0:
                    self.combo_backend.addItem(be_name)
        except Exception:
            pass
        self.tree_model = ElementTreeModel(
            None,
            backend_name,
            root_meta=root_meta,
            initial_nodes=nodes,
            parent=self,
        )
        self.proxy_model.setSourceModel(self.tree_model)
        root_proxy = self.proxy_model.index(0, 0)
        if root_proxy.isValid():
            self.tree_view.expand(root_proxy)
        if self.proxy_model._pid_filter is not None:
            self._ultimo_pid_sig = _assinatura_janelas_pid(
                self.proxy_model._pid_filter,
                self.chk_repassar_ppid.isChecked(),
                self._proc_map,
            )
            self._expandir_visiveis_sem_disparar_worker()
        qtd = len(nodes or [])
        self.lbl_selecionado.setText(
            f"Backend ativo: {backend_name} ({qtd} janela(s) no topo) — expanda ou clique para inspecionar."
        )
        self.statusBar().showMessage(f"Backend '{backend_name}' carregado ({qtd} janelas).", 4000)

    def _enqueue_worker_element_task(self, kind: str, item: QStandardItem, extras: dict[str, Any] | None = None) -> None:
        if self.tree_model is None:
            return
        el_ref = self.tree_model.get_element_info(item)
        if el_ref is None:
            return
        payload: dict[str, Any] = {
            "kind": kind,
            "gen": self._worker.current_generation(),
            "item_id": self.tree_model.item_uid(item),
            "backend": self.tree_model.backend_name,
        }
        if isinstance(el_ref, int):
            payload["el_id"] = el_ref
        else:
            payload["element_info"] = el_ref
        if extras:
            payload.update(extras)
        self._worker.enqueue(payload)

    def _ao_expandir_indice(self, proxy_index: QModelIndex, sync: bool = False) -> None:
        if self._suppress_expand_signal:
            return
        item = self._source_item_from_proxy(proxy_index)
        if item is None or self.tree_model is None or item.data(_ROLE_PLACEHOLDER) or item.data(_ROLE_LOADED):
            return
        if sync:
            self.tree_model.load_children(item, remaining_depth=0)
            return
        self._enqueue_worker_element_task("load_children", item, {"depth": 0})

    def _on_children_loaded(self, gen: int, item_id: int, nodes: list[dict[str, Any]], hit_limit: bool, proc_map: Any) -> None:
        if gen != self._worker.current_generation() or self.tree_model is None:
            return
        self._atualizar_proc_map(proc_map)
        item = self.tree_model.item_by_id(item_id)
        if item is None:
            return
        qtd = self.tree_model.apply_collected_children(item, nodes)
        if item_id in self._expandir_apos_carga:
            self._expandir_apos_carga.discard(item_id)
            p_idx = self.proxy_model.mapFromSource(self.tree_model.indexFromItem(item))
            if p_idx.isValid():
                self._suppress_expand_signal = True
                try:
                    self.tree_view.expandRecursively(p_idx, 2)
                finally:
                    self._suppress_expand_signal = False
        if hit_limit:
            self.statusBar().showMessage(
                f"Subárvore limitada a {_MAX_SUBTREE_NODES} controles — expanda nós específicos para aprofundar.",
                5000,
            )
        else:
            self.statusBar().showMessage(f"{qtd} elemento(s) carregado(s).", 2500)

    def _ao_clicar_controle(self, proxy_index: QModelIndex, sync: bool = False) -> None:
        item = self._source_item_from_proxy(proxy_index)
        if item is None or self.tree_model is None or item.data(_ROLE_PLACEHOLDER):
            return
        cached = item.data(_ROLE_PROPS)
        el = self.tree_model.get_element_info(item)
        self._item_selecionado_uid = self.tree_model.item_uid(item)
        if cached is not None or sync:
            props = self.tree_model.get_properties(item) if not isinstance(el, int) or cached is not None else []
            self.table_model.set_rows(props)
            self._elemento_selecionado = None if isinstance(el, int) else el
            self.lbl_selecionado.setText(f"Selecionado: {item.text()}")
            locator_cached = item.data(_ROLE_PROPS + 10)
            if locator_cached is not None:
                self.ed_locator.setPlainText(str(locator_cached))
            elif not isinstance(el, int):
                self.ed_locator.setPlainText(build_pywinauto_locator(el, self.tree_model.backend_name))
            return

        if el is None:
            return
        self.lbl_selecionado.setText(f"Lendo propriedades: {item.text()}...")
        self._enqueue_worker_element_task("load_props", item)

    def _on_props_loaded(
        self,
        gen: int,
        item_id: int,
        el_ref: Any,
        props: list[tuple[str, str]],
        locator: str,
        proc_map: Any,
    ) -> None:
        if gen != self._worker.current_generation() or self.tree_model is None:
            return
        self._atualizar_proc_map(proc_map)
        item = self.tree_model.item_by_id(item_id)
        if item is not None:
            item.setData(props, _ROLE_PROPS)
            item.setData(locator, _ROLE_PROPS + 10)
            self._item_selecionado_uid = item_id
            self.lbl_selecionado.setText(f"Selecionado: {item.text()}")
        self.table_model.set_rows(props)
        self._elemento_selecionado = None if isinstance(el_ref, int) else el_ref
        self.ed_locator.setPlainText(locator)

    def expandir_subarvore_selecionada(self) -> None:
        if self.tree_model is None:
            return
        proxy_idx = self.tree_view.currentIndex()
        if not proxy_idx.isValid():
            proxy_idx = self.proxy_model.index(0, 0)
        item = self._source_item_from_proxy(proxy_idx)
        if item is None:
            return
        el = self.tree_model.get_element_info(item)
        if el is None:
            return
        uid = self.tree_model.item_uid(item)
        self._expandir_apos_carga.add(uid)
        self._enqueue_worker_element_task("load_children", item, {"depth": 2})

    def _ao_alterar_filtro(self, texto: str) -> None:
        self.proxy_model.setFilterFixedString(texto)
        if texto.strip():
            self._expandir_visiveis_sem_disparar_worker()

    def _ao_duplo_clique_prop(self, index: QModelIndex) -> None:
        if not index.isValid():
            return
        val = self.table_model.data(self.table_model.index(index.row(), 1), Qt.DisplayRole)
        if val is not None:
            QApplication.clipboard().setText(str(val))
            self.statusBar().showMessage("Valor da propriedade copiado.", 2500)

    def copiar_locator(self) -> None:
        txt = self.ed_locator.toPlainText().strip()
        if txt:
            QApplication.clipboard().setText(txt)
            pid, ppid, _ = self._obter_pid_ppid_selecionado()
            item = self.tree_model.item_by_id(self._item_selecionado_uid) if (self.tree_model and self._item_selecionado_uid) else None
            self._registrar_historico("copiar_locator", item.text() if item else "-", pid, ppid, txt, "Copiado")
            self.statusBar().showMessage("Locator copiado para a área de transferência.", 3000)

    def _registrar_historico(
        self,
        acao: str,
        controle: str,
        pid: int | None,
        ppid: int | None,
        codigo: str,
        resultado: str,
    ) -> None:
        self._historico_usados.insert(
            0,
            {
                "hora": datetime.now().strftime("%H:%M:%S"),
                "acao": acao,
                "controle": controle,
                "pid": "" if pid is None else str(pid),
                "ppid": "" if ppid is None else str(ppid),
                "codigo": codigo,
                "resultado": resultado,
            },
        )
        if len(self._historico_usados) > 250:
            del self._historico_usados[250:]
        rotulo = f"Histórico ({len(self._historico_usados)})"
        self.right_tabs.setTabText(self._tab_historico_idx, rotulo)
        self.historico_widget._popular()

    def abrir_historico_usados(self) -> None:
        self.right_tabs.setCurrentIndex(self._tab_historico_idx)

    def _limpar_historico(self) -> None:
        self._historico_usados.clear()
        self.right_tabs.setTabText(self._tab_historico_idx, "Histórico (0)")
        self.historico_widget._popular()

    def _codigo_acao(self, base_locator: str, acao: str, texto: str = "") -> str:
        loc = next(
            (ln.strip() for ln in base_locator.splitlines() if ln.strip() and not ln.strip().startswith("#")),
            "control",
        )
        if acao == "set_text":
            return f"{loc}.set_text({texto!r})"
        if acao == "clique_direito":
            return f"{loc}.right_click_input()"
        if acao == "get_text":
            return f"{loc}.get_value()  # get_text"
        return f"{loc}.{acao}()"

    def executar_acao_selecionada(self, acao: str, sync: bool = False) -> None:
        if self.tree_model is None or not self._item_selecionado_uid:
            self.statusBar().showMessage("Selecione um controle na árvore antes de executar a função.", 3500)
            return
        item = self.tree_model.item_by_id(self._item_selecionado_uid)
        if item is None:
            return
        texto = self.ed_acao_texto.text() if acao == "set_text" else ""
        if sync:
            el = self.tree_model.get_element_info(item)
            if el is None or isinstance(el, int):
                return
            res = _executar_acao_controle(el, self.tree_model.backend_name, acao, texto=texto)
            self._on_action_done(self._worker.current_generation(), self._item_selecionado_uid, acao, texto, res)
            return
        self._enqueue_worker_element_task("run_action", item, {"acao": acao, "texto": texto})

    def _on_action_done(self, gen: int, item_id: int, acao: str, texto: str, resultado: str) -> None:
        if gen != self._worker.current_generation():
            return
        item = self.tree_model.item_by_id(item_id) if (self.tree_model and item_id) else None
        ctrl_nome = item.text() if item is not None else "-"
        pid, ppid, _ = self._obter_pid_ppid_selecionado()

        if acao == "cascade":
            QApplication.clipboard().setText(resultado)
            n_niveis = resultado.count(".child_window(") + 1
            self._registrar_historico(
                "script_cascade",
                ctrl_nome,
                pid,
                ppid,
                resultado,
                f"Copiado ({n_niveis} nível(is))",
            )
            self.lbl_acao_resultado.setText(f"Script Cascade copiado ({n_niveis} nível(is)):\n{resultado}")
            self.statusBar().showMessage(
                f"Script Cascade copiado para a área de transferência ({n_niveis} nível(is)).",
                4500,
            )
            return

        codigo = self._codigo_acao(self.ed_locator.toPlainText(), acao, texto)
        self._registrar_historico(f"{acao}()", ctrl_nome, pid, ppid, codigo, resultado)

        self.lbl_acao_resultado.setText(f"Retorno de {acao}(): {resultado}")
        if acao in ("window_text", "get_text") and resultado and not self.ed_acao_texto.text():
            self.ed_acao_texto.setText(resultado)
        self.statusBar().showMessage(f"{acao}() -> {resultado}", 4000)

    def capturar_preview_pid(self) -> None:
        txt_pid = self.ed_pid_filter.text().strip()
        pid_filtro = int(txt_pid) if txt_pid.isdigit() else None
        backend_name = self.tree_model.backend_name if self.tree_model else self.combo_backend.currentText()
        payload: dict[str, Any] = {
            "kind": "resolve_capture",
            "gen": self._worker.current_generation(),
            "backend": backend_name,
            "pid_filter": pid_filtro,
            "repassar_ppid": self.chk_repassar_ppid.isChecked(),
        }
        if self.tree_model is not None and self._item_selecionado_uid:
            item = self.tree_model.item_by_id(self._item_selecionado_uid)
            if item is not None:
                el_ref = self.tree_model.get_element_info(item)
                if isinstance(el_ref, int):
                    payload["el_id"] = el_ref
                elif el_ref is not None:
                    payload["element_info"] = el_ref
        if self.tree_model is not None and self.tree_model.rowCount() > 0:
            root_item = self.tree_model.item(0, 0)
            root_ref = self.tree_model.get_element_info(root_item)
            if isinstance(root_ref, int):
                payload["root_el_id"] = root_ref
            elif root_ref is not None:
                payload["root_element_info"] = root_ref

        self._worker.enqueue(payload)

    def _restaurar_inspetor_para_frente(self) -> None:
        if callable(self._restore_self_fn):
            self._restore_self_fn()
            return
        if self.isMinimized():
            self.showNormal()
        self.raise_()
        self.activateWindow()
        _trazer_hwnd_para_frente(int(self.winId()))

    def _ao_alterar_flags_preview(self) -> None:
        self.chk_desc_pid.setEnabled(self.chk_destacar_ctrl.isChecked())
        self._atualizar_render_preview()

    def _atualizar_render_preview(self) -> None:
        if self._ultimo_preview_raw_pixmap is None or self._ultimo_preview_info is None:
            return
        info = self._ultimo_preview_info
        win_rect = info.get("win_rect")
        ctrl_rect = info.get("ctrl_rect")
        if not win_rect:
            return
        wl, wt, _wr, _wb = win_rect
        pix = self._ultimo_preview_raw_pixmap.copy()

        if self.chk_destacar_ctrl.isChecked() and ctrl_rect is not None:
            cl, ct, cr, cb = ctrl_rect
            rx, ry = cl - wl, ct - wt
            rw, rh = max(2, cr - cl), max(2, cb - ct)
            painter = QPainter(pix)
            painter.setRenderHint(QPainter.Antialiasing)
            painter.fillRect(rx, ry, rw, rh, QColor(239, 68, 68, 40))
            painter.setPen(QPen(QColor("#ef4444"), 3))
            painter.drawRect(rx, ry, rw, rh)
            if self.chk_desc_pid.isChecked():
                badge = f"PID {info.get('pid') or '-'} | ({cl},{ct}) {rw}x{rh}"
                painter.setPen(QColor("#ffffff"))
                tag_y = max(14, ry - 6)
                painter.fillRect(rx, tag_y - 14, min(pix.width() - rx, len(badge) * 7 + 12), 18, QColor("#ef4444"))
                painter.drawText(rx + 6, tag_y, badge)
            painter.end()

        self._ultimo_preview_pixmap = pix
        scaled = pix.scaled(820, 560, Qt.KeepAspectRatio, Qt.SmoothTransformation) if (pix.width() > 820 or pix.height() > 560) else pix
        self.lbl_preview_img.setPixmap(scaled)
        self.lbl_preview_img.setText("")

    def _on_capture_ready(self, gen: int, info: dict[str, Any]) -> None:
        if gen != self._worker.current_generation():
            return
        if not info.get("win_rect"):
            return

        pid = info.get("pid")
        hwnd = info.get("hwnd")
        deve_alternar = bool(hwnd and (pid is None or int(pid) != os.getpid()))

        if deve_alternar:
            if callable(self._focus_hwnd_fn):
                self._focus_hwnd_fn(int(hwnd))
            else:
                _trazer_hwnd_para_frente(int(hwnd))

            atraso = max(0, int(self._capture_focus_delay_ms))
            if atraso > 0:
                self.statusBar().showMessage("Trazendo aplicação alvo para frente antes de capturar...", atraso + 400)
                QTimer.singleShot(
                    atraso,
                    lambda g=gen, inf=dict(info): self._concluir_captura_preview(g, inf, deve_restaurar=True),
                )
                return

        self._concluir_captura_preview(gen, info, deve_restaurar=deve_alternar)

    def _concluir_captura_preview(self, gen: int, info: dict[str, Any], deve_restaurar: bool = False) -> None:
        if gen != self._worker.current_generation():
            return
        info = dict(info)
        hwnd = info.get("hwnd")
        win_rect = info.get("win_rect")
        if not win_rect:
            return
        if not callable(self._grab_rect_fn) and hwnd:
            dwm_rect = _obter_rect_visivel_dwm(int(hwnd))
            if win_rect[0] <= -30000:
                rect_atual = dwm_rect or _obter_rect_hwnd(int(hwnd))
                if rect_atual is not None:
                    win_rect = rect_atual
                    info["win_rect"] = win_rect
            elif dwm_rect is not None:
                dl, dt, dr, db = dwm_rect
                wl_o, wt_o, wr_o, wb_o = win_rect
                if (
                    0 <= dl - wl_o <= 24
                    and 0 <= dt - wt_o <= 24
                    and 0 <= wr_o - dr <= 24
                    and 0 <= wb_o - db <= 24
                ):
                    win_rect = dwm_rect
                    info["win_rect"] = win_rect

        wl, wt, wr, wb = win_rect
        cap_w, cap_h = max(1, wr - wl), max(1, wb - wt)

        if callable(self._grab_rect_fn):
            raw_pix = self._grab_rect_fn(wl, wt, cap_w, cap_h)
        else:
            cx, cy = wl + cap_w // 2, wt + cap_h // 2
            screens = QGuiApplication.screens()
            screen = next((s for s in screens if s.geometry().contains(cx, cy)), None) or QGuiApplication.primaryScreen()
            raw_pix = screen.grabWindow(0, wl, wt, cap_w, cap_h) if screen is not None else QPixmap()

        if raw_pix.isNull():
            raw_pix = QPixmap(cap_w, cap_h)
            raw_pix.fill(QColor("#1e293b"))

        if deve_restaurar:
            self._restaurar_inspetor_para_frente()

        self._ultimo_preview_raw_pixmap = raw_pix
        self._ultimo_preview_info = info
        self._atualizar_render_preview()

        ctrl_rect = info.get("ctrl_rect")
        self.btn_salvar_print.setEnabled(True)
        self.btn_copiar_print.setEnabled(True)

        self.lbl_preview_info.setText(
            f"<b>Controle:</b> {info.get('label', '-')} &nbsp;|&nbsp; "
            f"<b>process_id:</b> {info.get('pid') or '-'} &nbsp;|&nbsp; "
            f"<b>parent_process_id:</b> {info.get('ppid') or '-'} ({info.get('exe') or '-'})<br>"
            f"<b>Janela:</b> ({wl}, {wt}, {wr}, {wb}) &nbsp;|&nbsp; "
            f"<b>Localização Controle:</b> {ctrl_rect}"
        )
        self.right_tabs.setCurrentIndex(1)
        self._registrar_historico(
            "print_screen",
            str(info.get("label") or "-"),
            info.get("pid"),
            info.get("ppid"),
            f"# Print PID={info.get('pid')} rect={ctrl_rect}",
            f"{cap_w}x{cap_h}",
        )
        self.statusBar().showMessage(f"Preview capturado ({cap_w}x{cap_h}) para PID={info.get('pid')}.", 4000)

    def salvar_preview_png(self) -> None:
        if self._ultimo_preview_pixmap is None or self._ultimo_preview_pixmap.isNull():
            return
        caminho, _ = QFileDialog.getSaveFileName(self, "Salvar Print Screen (Preview)", "preview_controle.png", "PNG (*.png)")
        if caminho:
            self._ultimo_preview_pixmap.save(caminho, "PNG")
            self.statusBar().showMessage(f"Imagem salva em: {caminho}", 4000)

    def copiar_preview_imagem(self) -> None:
        if self._ultimo_preview_pixmap is None or self._ultimo_preview_pixmap.isNull():
            return
        QApplication.clipboard().setPixmap(self._ultimo_preview_pixmap)
        self.statusBar().showMessage("Print Screen copiado para a área de transferência.", 3000)

    def aplicar_tema(self, tema: str, salvar: bool = True) -> None:
        self._tema_atual = "light" if tema == "light" else "dark"
        qss = gerar_stylesheet_principal(self._tema_atual)
        if qss:
            self.setStyleSheet(qss)
        if salvar:
            self.settings.setValue("Tema", self._tema_atual)

    def keyPressEvent(self, event) -> None:
        if event.key() == Qt.Key_F5:
            self.carregar_backend(self.combo_backend.currentText())
            event.accept()
            return
        super().keyPressEvent(event)

    def _restaurar_geometria(self) -> None:
        geometry = self.settings.value("Geometry")
        if isinstance(geometry, (QByteArray, bytes, bytearray)) and len(geometry) > 0:
            self.restoreGeometry(geometry)
            if self.isMinimized():
                self.setWindowState(Qt.WindowNoState)
            screens = QGuiApplication.screens()
            if screens and not any(s.availableGeometry().intersects(self.frameGeometry()) for s in screens):
                area = screens[0].availableGeometry()
                self.resize(min(1220, area.width() - 60), min(780, area.height() - 60))
                self.move(area.center() - self.rect().center())

    def closeEvent(self, event) -> None:
        self._pid_watch_timer.stop()
        self.settings.setValue("Geometry", self.saveGeometry())
        self.settings.setValue("Tema", self._tema_atual)
        self._worker.stop()
        super().closeEvent(event)


# Aliases de compatibilidade caso algum script externo importe os nomes legados
MyWindow = WinAutoInspectWindow
MyTreeModel = ElementTreeModel
MyTableModel = PropertyTableModel


def main() -> None:
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    window = WinAutoInspectWindow()
    window.show()
    window.raise_()
    window.activateWindow()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
