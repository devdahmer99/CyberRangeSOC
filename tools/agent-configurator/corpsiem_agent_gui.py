#!/usr/bin/env python3
"""
CorpSIEM Agent Configurator — App Desktop multiplataforma (Windows e Linux).
Permite configurar IP/URL do servidor CorpSIEM, API Key, papel do host,
quarentena remota (Active Response), logs e diretórios FIM, testar conexão
e iniciar/parar o agente nativo Rust.

Uso:
  python3 corpsiem_agent_gui.py
  python3 corpsiem_agent_gui.py --config /caminho/config.json
  python3 corpsiem_agent_gui.py --self-check
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

IS_WINDOWS = platform.system() == "Windows"


def default_config_path() -> Path:
    if IS_WINDOWS:
        return Path(r"C:\ProgramData\CorpSIEM\Agent\config.json")
    etc_dir = Path("/etc/corpsiem-agent")
    if os.geteuid() == 0 if hasattr(os, "geteuid") else False:
        return etc_dir / "config.json"
    if (etc_dir / "config.json").exists() and os.access(etc_dir / "config.json", os.W_OK):
        return etc_dir / "config.json"
    return Path.home() / ".config" / "corpsiem-agent" / "config.json"


def default_state_dir() -> str:
    if IS_WINDOWS:
        return r"C:\ProgramData\CorpSIEM\Agent\state"
    if os.geteuid() == 0 if hasattr(os, "geteuid") else False:
        return "/var/lib/corpsiem-agent"
    return str(Path.home() / ".local" / "share" / "corpsiem-agent")


def find_agent_binary() -> Path | None:
    exe = "corpsiem-agent.exe" if IS_WINDOWS else "corpsiem-agent"
    here = Path(__file__).resolve().parent
    candidates = [
        here / exe,
        here.parent.parent / "agent" / "target" / "release" / exe,
        Path(r"C:\Program Files\CorpSIEM\Agent\corpsiem-agent.exe") if IS_WINDOWS else Path("/usr/local/bin/corpsiem-agent"),
    ]
    for c in candidates:
        if c.exists():
            return c
    on_path = shutil.which(exe)
    return Path(on_path) if on_path else None


def load_config(path: Path) -> dict:
    base = {
        "engine_url": "http://127.0.0.1:9201",
        "api_key": "",
        "host": socket.gethostname().upper(),
        "role": "Endpoint",
        "state_dir": default_state_dir(),
        "poll_secs": 5,
        "enable_response": False,
        "dry_run": False,
        "watch_logs": [],
        "fim_dirs": [],
    }
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                base.update(loaded)
        except Exception:
            pass
    return base


def save_config(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if not IS_WINDOWS:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def test_siem_connection(engine_url: str, api_key: str, host: str, role: str, enable_response: bool) -> tuple[bool, str]:
    base = engine_url.rstrip("/")
    if not base.startswith(("http://", "https://")):
        return False, "URL inválida. Use http://IP:9201 ou https://host:9201"
    try:
        with urllib.request.urlopen(f"{base}/health", timeout=6) as resp:
            if resp.status < 200 or resp.status >= 300:
                return False, f"Servidor respondeu HTTP {resp.status} em /health"
    except Exception as exc:
        return False, f"Falha ao acessar {base}/health: {exc}"

    payload = json.dumps({
        "host": host or socket.gethostname().upper(),
        "os": platform.system().lower(),
        "role": role or "Endpoint",
        "agent_version": "0.3.0-configurator",
        "active_response_enabled": bool(enable_response),
    }).encode("utf-8")
    headers = {"Content-Type": "application/json", "X-CorpSIEM-Host": host or "ENDPOINT"}
    if api_key.strip():
        headers["X-Api-Key"] = api_key.strip()
    req = urllib.request.Request(f"{base}/api/v1/agents/heartbeat", data=payload, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            return True, f"Conectado com sucesso (HTTP {resp.status}). Host '{host}' validado no CorpSIEM."
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            return False, "API Key rejeitada (HTTP 401). Gere ou copie uma chave válida em /Admin/Settings."
        return False, f"Servidor respondeu HTTP {exc.code} ao validar API Key."
    except Exception as exc:
        return False, f"Erro ao enviar heartbeat de teste: {exc}"


def launch_gui(config_path: Path) -> None:
    import tkinter as tk
    from tkinter import messagebox, ttk

    BG = "#0b1220"
    CARD = "#131c31"
    FG = "#e6edf3"
    MUTED = "#94a3b8"
    ACCENT = "#3b82f6"
    OK = "#22c55e"
    ERR = "#ef4444"

    root = tk.Tk()
    root.title("CorpSIEM Agent Configurator")
    root.geometry("680x690")
    root.minsize(620, 620)
    root.configure(bg=BG)

    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except Exception:
        pass
    style.configure("TFrame", background=BG)
    style.configure("Card.TFrame", background=CARD)
    style.configure("TLabel", background=CARD, foreground=FG, font=("Segoe UI", 10))
    style.configure("Header.TLabel", background=BG, foreground=FG, font=("Segoe UI", 15, "bold"))
    style.configure("Sub.TLabel", background=BG, foreground=MUTED, font=("Segoe UI", 9))
    style.configure("TCheckbutton", background=CARD, foreground=FG, font=("Segoe UI", 10))

    cfg = load_config(config_path)
    agent_proc: dict[str, subprocess.Popen | None] = {"proc": None}

    header = ttk.Frame(root, padding=(18, 14, 18, 8))
    header.pack(fill="x")
    ttk.Label(header, text="CorpSIEM — Configurador do Agente", style="Header.TLabel").pack(anchor="w")
    ttk.Label(header, text=f"SO: {platform.system()} {platform.release()}  •  Arquivo: {config_path}", style="Sub.TLabel").pack(anchor="w", pady=(2, 0))

    card = ttk.Frame(root, style="Card.TFrame", padding=16)
    card.pack(fill="both", expand=True, padx=18, pady=6)
    card.columnconfigure(1, weight=1)

    v_url = tk.StringVar(value=str(cfg.get("engine_url", "")))
    v_key = tk.StringVar(value=str(cfg.get("api_key", "")))
    v_host = tk.StringVar(value=str(cfg.get("host", socket.gethostname().upper())))
    v_role = tk.StringVar(value=str(cfg.get("role", "Endpoint")))
    v_poll = tk.StringVar(value=str(cfg.get("poll_secs", 5)))
    v_resp = tk.BooleanVar(value=bool(cfg.get("enable_response", False)))
    v_dry = tk.BooleanVar(value=bool(cfg.get("dry_run", False)))
    v_show_key = tk.BooleanVar(value=False)

    def mk_entry(row: int, label: str, var: tk.StringVar, show: str = "") -> tk.Entry:
        ttk.Label(card, text=label).grid(row=row, column=0, sticky="w", pady=5, padx=(0, 12))
        e = tk.Entry(card, textvariable=var, show=show, bg="#0b1220", fg=FG, insertbackground=FG, relief="flat", font=("Consolas", 10))
        e.grid(row=row, column=1, sticky="ew", pady=5, ipady=5)
        return e

    mk_entry(0, "IP / URL do Servidor:", v_url)
    key_entry = mk_entry(1, "API Key do Agente:", v_key, show="•")

    def toggle_key() -> None:
        key_entry.configure(show="" if v_show_key.get() else "•")

    ttk.Checkbutton(card, text="Mostrar API Key", variable=v_show_key, command=toggle_key).grid(row=2, column=1, sticky="w")
    mk_entry(3, "Hostname deste host:", v_host)

    ttk.Label(card, text="Papel corporativo:").grid(row=4, column=0, sticky="w", pady=5, padx=(0, 12))
    roles = ["Endpoint", "Workstation", "WebServer", "AppServer", "DatabaseServer", "LinuxServer", "DomainController", "ContainerHost"]
    role_box = ttk.Combobox(card, textvariable=v_role, values=roles, state="readonly")
    role_box.grid(row=4, column=1, sticky="ew", pady=5)

    mk_entry(5, "Intervalo de Polling (s):", v_poll)

    ttk.Checkbutton(card, text="Habilitar Quarentena Remota / Forense (Active Response)", variable=v_resp).grid(row=6, column=0, columnspan=2, sticky="w", pady=(10, 2))
    ttk.Checkbutton(card, text="Modo Seguro (Dry-Run — não altera firewall real)", variable=v_dry).grid(row=7, column=0, columnspan=2, sticky="w", pady=(0, 8))

    ttk.Label(card, text="Logs monitorados (1 por linha, caminho:source):").grid(row=8, column=0, columnspan=2, sticky="w", pady=(6, 2))
    txt_logs = tk.Text(card, height=4, bg="#0b1220", fg=FG, insertbackground=FG, relief="flat", font=("Consolas", 9))
    txt_logs.grid(row=9, column=0, columnspan=2, sticky="ew")
    txt_logs.insert("1.0", "\n".join(cfg.get("watch_logs", [])))

    ttk.Label(card, text="Diretórios FIM SHA-256 (1 por linha):").grid(row=10, column=0, columnspan=2, sticky="w", pady=(8, 2))
    txt_fim = tk.Text(card, height=3, bg="#0b1220", fg=FG, insertbackground=FG, relief="flat", font=("Consolas", 9))
    txt_fim.grid(row=11, column=0, columnspan=2, sticky="ew")
    txt_fim.insert("1.0", "\n".join(cfg.get("fim_dirs", [])))

    status_var = tk.StringVar(value="Pronto. Configure o servidor e clique em 'Testar Conexão'.")
    status_lbl = tk.Label(root, textvariable=status_var, bg=BG, fg=MUTED, font=("Segoe UI", 9), anchor="w", justify="left", wraplength=640)
    status_lbl.pack(fill="x", padx=20, pady=(4, 4))

    def collect_data() -> dict:
        try:
            poll_val = max(1, int(v_poll.get().strip() or "5"))
        except ValueError:
            poll_val = 5
        logs = [l.strip() for l in txt_logs.get("1.0", "end").splitlines() if l.strip()]
        fims = [l.strip() for l in txt_fim.get("1.0", "end").splitlines() if l.strip()]
        return {
            "engine_url": v_url.get().strip(),
            "api_key": v_key.get().strip(),
            "host": v_host.get().strip() or socket.gethostname().upper(),
            "role": v_role.get().strip() or "Endpoint",
            "state_dir": cfg.get("state_dir") or default_state_dir(),
            "poll_secs": poll_val,
            "enable_response": bool(v_resp.get()),
            "dry_run": bool(v_dry.get()),
            "watch_logs": logs,
            "fim_dirs": fims,
        }

    def set_status(msg: str, color: str = MUTED) -> None:
        status_var.set(msg)
        status_lbl.configure(fg=color)

    def on_save() -> None:
        try:
            data = collect_data()
            save_config(config_path, data)
            set_status(f"Configuração salva em {config_path}", OK)
        except Exception as exc:
            set_status(f"Erro ao salvar: {exc}", ERR)
            messagebox.showerror("Erro ao salvar", str(exc))

    def on_test() -> None:
        data = collect_data()
        set_status("Testando conexão e validando API Key...", ACCENT)

        def worker() -> None:
            ok, msg = test_siem_connection(data["engine_url"], data["api_key"], data["host"], data["role"], data["enable_response"])
            root.after(0, lambda: set_status(msg, OK if ok else ERR))

        threading.Thread(target=worker, daemon=True).start()

    def on_start() -> None:
        if agent_proc["proc"] and agent_proc["proc"].poll() is None:
            set_status(f"Agente já está rodando (PID {agent_proc['proc'].pid}).", OK)
            return
        on_save()
        bin_path = find_agent_binary()
        if not bin_path:
            set_status("Binário corpsiem-agent não encontrado. Compile em agent/ ou coloque ao lado deste app.", ERR)
            return
        try:
            proc = subprocess.Popen([str(bin_path), "--config", str(config_path)])
            agent_proc["proc"] = proc
            set_status(f"Agente iniciado em segundo plano (PID {proc.pid}) usando {bin_path.name}", OK)
        except Exception as exc:
            set_status(f"Falha ao iniciar agente: {exc}", ERR)

    def on_stop() -> None:
        proc = agent_proc["proc"]
        if proc and proc.poll() is None:
            proc.terminate()
            set_status(f"Agente (PID {proc.pid}) encerrado.", MUTED)
        else:
            set_status("Nenhum processo de agente iniciado por esta janela.", MUTED)

    btns = ttk.Frame(root, padding=(18, 6, 18, 16))
    btns.pack(fill="x")
    tk.Button(btns, text="Testar Conexão", command=on_test, bg="#1e293b", fg=FG, relief="flat", padx=12, pady=7, font=("Segoe UI", 9, "bold")).pack(side="left", padx=(0, 8))
    tk.Button(btns, text="Salvar Configuração", command=on_save, bg=ACCENT, fg="white", relief="flat", padx=14, pady=7, font=("Segoe UI", 9, "bold")).pack(side="left", padx=(0, 8))
    tk.Button(btns, text="Iniciar Agente", command=on_start, bg="#15803d", fg="white", relief="flat", padx=12, pady=7, font=("Segoe UI", 9, "bold")).pack(side="left", padx=(0, 8))
    tk.Button(btns, text="Parar", command=on_stop, bg="#7f1d1d", fg="white", relief="flat", padx=12, pady=7, font=("Segoe UI", 9, "bold")).pack(side="left")

    root.mainloop()


def main() -> int:
    args = sys.argv[1:]
    cfg_path = default_config_path()
    if "--config" in args:
        idx = args.index("--config")
        if idx + 1 < len(args):
            cfg_path = Path(args[idx + 1])

    if "--self-check" in args:
        bin_path = find_agent_binary()
        print(json.dumps({
            "os": platform.system(),
            "config_path": str(cfg_path),
            "state_dir": default_state_dir(),
            "agent_binary": str(bin_path) if bin_path else None,
        }, indent=2))
        return 0

    launch_gui(cfg_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
