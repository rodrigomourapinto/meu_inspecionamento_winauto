# meu_winauto_inspect
[![Pywinauto](https://img.shields.io/pypi/v/pywinauto?label=Pywinauto&color=blue)](https://pywinauto.readthedocs.io/en/latest/)
[![PyPI Python Version](https://img.shields.io/pypi/pyversions/pywinauto)](https://www.python.org/downloads/)
[![Python](https://img.shields.io/badge/python-3.15-blue)](#)

Inspetor de janelas e controles Windows (pywinauto) em PySide6

<img width="962" height="812" alt="image" src="https://github.com/user-attachments/assets/ee75c8d8-711f-42ff-a0bf-013516a96562" />

Aplicativo desktop assíncrono em **PySide6** para inspecionar e testar controles Windows (`uia`, `win32` ):

- **Filtro por `process_id` e repasse para `parent_process_id`**:
  - Filtra controles pelo `process_id` (PID), permitindo **Repassar `parent_process_id`** recursivamente pela árvore de processos (`CreateToolhelp32Snapshot`) e usar os botões **Filtrar PID Selecionado** e **Repassar -> parent_process_id**.

- **Aba `Propriedades & Ações` — Funções Básicas no Controle Selecionado**:
  - **`window_text()`**: lê `window_text()` / `name`.
  - **`get_text()`**: lê o texto/valor tentando `get_text()`, `get_value()`, `iface_value.CurrentValue`, `text_block()`, `legacy_properties()["Value"]`, `window_text()`, `texts()` e `name`.
  - **`click()`** e **`clique_direito()`**: executam clique esquerdo/direito com fallbacks entre métodos Win32 e UIA (`click`, `click_input`, `invoke`, `right_click`, `right_click_input`).
  - **`set_focus()`** e **`set_text()`**: aplicam foco e definem texto com fallback (`set_text`, `set_edit_text`, `iface_value.SetValue`, `type_keys`).
  - **`Script Cascade` (`build_pywinauto_cascade_script`)**: gera o script Python completo em cascata desde `Application(backend=...).connect(process=...)` e `app.window(...)` até cada `.child_window(...)` intermediário e o controle/botão final (copia automaticamente para a área de transferência, exibe na área de retorno e registra no histórico).

- **Aba `Preview / Print Screen (PID)`**:
  - Traz a janela alvo (`HWND` do `process_id`) para primeiro plano antes da captura, captura o print screen recortando a borda/sombra invisível do Windows via `DwmGetWindowAttribute` (`DWMWA_EXTENDED_FRAME_BOUNDS`) e retorna automaticamente o foco para o inspetor.
  - Desenha o quadrado destacando a posição exata do controle (`Destacar controle (quadrado)`), com checkbox **`Exibir descrição PID no quadrado`** (desmarcado por padrão para exibir apenas o quadrado) e atualização ao vivo, além de **Salvar PNG...** e **Copiar Imagem**.

- **Aba `Histórico (N)` (`HistoricoUsadosWidget`)**:
  - Registra automaticamente todas as ações executadas, cópias de locator, scripts cascade e prints com hora, controle, `PID / Parent PID`, código e retorno.
  - Gera o **Script Python acumulado na ordem cronológica de execução** (pronto para copiar linha a linha ou completo) e permite limpar o histórico sem sair da janela principal.

- **Controles gerais**: barra de filtro textual, **Recarregar (F5)**, **Expandir (+2)**, **Cancelar**, **Limpar Tela** e alternância de tema **Escuro / Claro** (`autowin/ui_theme.py`).


[documentação pywinauto](https://pywinauto.readthedocs.io/en/latest/getting_started.html#attribute-resolution-magic)
