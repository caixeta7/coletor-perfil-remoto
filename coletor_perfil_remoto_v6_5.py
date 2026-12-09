import os
import re
import sys
import math
import time
import zlib
import queue
import struct
import ctypes
import subprocess
import threading
from ctypes import wintypes
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
import tkinter as tk
import tkinter.font as tkfont
from tkinter import filedialog, messagebox

APP_VERSION = "6.5"

EXCLUDED_PROFILES = {
    "all users",
    "default",
    "default user",
    "defaultapppool",
    "public",
    "administrador",
    "admin",
    "wdagutilityaccount",
    "temp",
}

STANDARD_FOLDERS = {
    "Desktop": "Desktop",
    "Documents": "Documents",
    "Downloads": "Downloads",
    "Pictures": "Pictures",
    "Videos": "Videos",
    "Music": "Music",
}

# Pastas fora do perfil, relativas a C:\ da máquina remota, copiadas junto na cópia completa.
RFB_FOLDER = "Arquivos de Programas RFB"

FAST_ROBOCOPY_FLAGS = ["/E", "/MT:16", "/R:0", "/W:0", "/COPY:DAT", "/DCOPY:T", "/XJ", "/NP", "/NFL", "/NDL", "/NJH", "/NJS"]
SINGLE_FILE_FLAGS = ["/R:0", "/W:0", "/COPY:DAT", "/DCOPY:T", "/XJ", "/NP", "/NJH", "/NJS"]

# Robocopy escreve no idioma do Windows: aceita pt-BR e inglês.
ERROR_FILE_RE = re.compile(r"(?:ERRO|ERROR)\s+(\d+).*?(?:Copiando Arquivo|Copying File)\s+(.+)$", re.IGNORECASE)
ERROR_DIR_RE = re.compile(r"(?:ERRO|ERROR)\s+(\d+).*?(?:Copiando Diret[óo]rio|Copying Directory)\s+(.+)$", re.IGNORECASE)
NETWORK_ERROR_CODES = {"64", "121", "53", "67"}
LOCKED_ERROR_CODES = {"32"}
BINARY_EXTENSIONS = {".pst", ".ost", ".iso", ".mp4", ".zip", ".7z", ".rar", ".bak", ".vhd", ".vhdx"}
MACHINE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,253}$")


class UserCancelledCopy(Exception):
    pass


@dataclass
class PlanItem:
    label: str
    source: str
    destination: str
    mode: str  # fast_dir | per_file | type_filtered_dir


@dataclass
class CopyIssue:
    code: str
    path: str
    detail: str
    stage: str


@dataclass
class StepResult:
    label: str
    mode: str
    success: bool = True
    warning: bool = False
    processed: int = 0
    copied: int = 0
    skipped: int = 0
    issues: list[CopyIssue] = field(default_factory=list)


@dataclass
class JobResult:
    machine: str
    user: str
    destination_root: str
    log_path: str
    planned_steps: int
    steps: list[StepResult] = field(default_factory=list)
    cancelled: bool = False

    @property
    def ok_steps(self) -> int:
        return sum(1 for s in self.steps if s.success and not s.warning)

    @property
    def warning_steps(self) -> int:
        return sum(1 for s in self.steps if s.success and s.warning)

    @property
    def failed_steps(self) -> int:
        return sum(1 for s in self.steps if not s.success)

    @property
    def processed_files(self) -> int:
        return sum(s.processed for s in self.steps)

    @property
    def copied_files(self) -> int:
        return sum(s.copied for s in self.steps)

    @property
    def skipped_files(self) -> int:
        return sum(s.skipped for s in self.steps)


def now_str() -> str:
    return datetime.now().strftime("%d/%m/%Y %H:%M:%S")


def ensure_dir(path: str) -> None:
    Path(path).mkdir(parents=True, exist_ok=True)


def normalize_machine_name(machine_name: str) -> str:
    machine = machine_name.strip().lstrip("\\").strip()
    # Fronteira de confiança: o nome vai para caminhos UNC e para um script PowerShell.
    if not MACHINE_RE.match(machine):
        raise ValueError(f"Nome de máquina inválido: \"{machine_name.strip()}\". Use só o nome ou o IP, sem barras.")
    return machine


def remote_users_root(machine_name: str) -> str:
    return rf"\\{normalize_machine_name(machine_name)}\C$\Users"


def get_remote_users(machine_name: str):
    users_root = remote_users_root(machine_name)
    if not os.path.exists(users_root):
        raise FileNotFoundError(
            f"Não foi possível acessar {users_root}. Verifique rede, SMB, firewall e permissões administrativas."
        )
    users = []
    for entry in os.listdir(users_root):
        low = entry.lower()
        if low in EXCLUDED_PROFILES or low.startswith("defaultuser"):
            continue
        if os.path.isdir(os.path.join(users_root, entry)):
            users.append(entry)
    return sorted(users, key=str.lower)


def find_onedrive_folders(user_profile_path: str):
    found = []
    try:
        for entry in os.listdir(user_profile_path):
            if entry.lower().startswith("onedrive") and os.path.isdir(os.path.join(user_profile_path, entry)):
                found.append(entry)
    except OSError:
        pass
    return sorted(found, key=str.lower)


# ---------------------------------------------------------------------------
# Detecção do usuário logado
# ---------------------------------------------------------------------------

def oem_encoding() -> str:
    # Ferramentas de console (robocopy, quser) escrevem na página OEM (cp850 no Brasil), não na ANSI.
    try:
        return f"cp{ctypes.windll.kernel32.GetOEMCP()}"
    except Exception:
        return "cp850"


def _hidden_flags():
    if os.name != "nt":
        return {}
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0
    return {"startupinfo": si, "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}


def run_hidden(cmd, timeout: int, encoding: str):
    # stdin=DEVNULL é obrigatório no .exe sem console; sem ele o subprocess falha com "identificador inválido".
    return subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL, text=True, encoding=encoding,
                          errors="replace", timeout=timeout, **_hidden_flags())


if os.name == "nt":
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.CreateFileW.restype = wintypes.HANDLE
    _k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                 wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _INVALID_HANDLE = wintypes.HANDLE(-1).value


def hive_in_use(ntuser_path: str):
    """True se o NTUSER.DAT está bloqueado (usuário logado), False se livre, None se não deu para saber."""
    handle = _k32.CreateFileW(ntuser_path, 0x80000000, 0x7, None, 3, 0x80, None)  # GENERIC_READ, share all, OPEN_EXISTING
    if handle in (None, _INVALID_HANDLE):
        err = ctypes.get_last_error()
        return True if err in (32, 33) else None  # violação de compartilhamento / bloqueio
    _k32.CloseHandle(handle)
    return False


def profiles_in_use(machine: str, profiles):
    root = remote_users_root(machine)
    return [p for p in profiles if hive_in_use(os.path.join(root, p, "NTUSER.DAT"))]


def newest_profile(machine: str, profiles):
    root = remote_users_root(machine)

    def mtime(p):
        try:
            return os.path.getmtime(os.path.join(root, p, "NTUSER.DAT"))
        except OSError:
            return 0
    return max(profiles, key=mtime)


def parse_quser_output(text: str):
    lines = [line for line in text.splitlines() if line.strip()]
    active, others = [], []
    for line in lines[1:]:  # primeira linha é o cabeçalho
        tokens = line.strip().lstrip(">").split()
        if not tokens:
            continue
        bucket = active if re.search(r"\b(Active|Ativo)\b", line, re.IGNORECASE) else others
        bucket.append(tokens[0])
    return list(dict.fromkeys(active + others))


def query_sessions_quser(machine: str):
    windir = os.environ.get("SystemRoot", r"C:\Windows")
    exe = next((p for p in (os.path.join(windir, "Sysnative", "quser.exe"), os.path.join(windir, "System32", "quser.exe"))
                if os.path.exists(p)), "quser.exe")
    result = run_hidden([exe, f"/server:{machine}"], timeout=20, encoding=oem_encoding())
    names = parse_quser_output(result.stdout)
    if not names and result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout).strip() or f"código {result.returncode}")
    return names


CIM_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
foreach ($proto in 'Dcom', 'Wsman') {
  try {
    $s = New-CimSession -ComputerName '__MACHINE__' -SessionOption (New-CimSessionOption -Protocol $proto) -OperationTimeoutSec 12
    try {
      $u = (Get-CimInstance -CimSession $s Win32_ComputerSystem).UserName
      if ($u) { $u }
      Get-CimInstance -CimSession $s Win32_Process -Filter "Name='explorer.exe'" | ForEach-Object {
        $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner
        if ($o.User) { $o.Domain + '\' + $o.User }
      }
      break
    } finally { Remove-CimSession $s }
  } catch { [Console]::Error.WriteLine("$proto" + ': ' + $_.Exception.Message) }
}
"""


def query_sessions_cim(machine: str):
    script = CIM_SCRIPT.replace("__MACHINE__", machine)  # machine já validado por MACHINE_RE
    result = run_hidden(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
                        timeout=45, encoding="utf-8")
    names = list(dict.fromkeys(line.strip() for line in result.stdout.splitlines() if line.strip()))
    if not names and result.stderr.strip():
        raise RuntimeError(" | ".join(line.strip() for line in result.stderr.splitlines() if line.strip())[:300])
    return names


def match_profile_folder(account: str, profiles):
    """Mapeia 'DOMINIO\\usuario' ou 'usuario@dominio' para a pasta em C:\\Users (ex.: usuario, usuario.DOMINIO)."""
    domain, _, user = account.strip().rpartition("\\")
    user = user.split("@")[0].lower()
    by_lower = {p.lower(): p for p in profiles}
    if user in by_lower:
        return by_lower[user]
    if domain and f"{user}.{domain.lower()}" in by_lower:
        return by_lower[f"{user}.{domain.lower()}"]
    return next((p for p in profiles if p.lower().startswith(user + ".")), None)


def detect_logged_user(machine_name: str):
    """Retorna (pasta_do_perfil, como_foi_detectado, lista_de_perfis)."""
    machine = normalize_machine_name(machine_name)
    profiles = get_remote_users(machine)
    locked = profiles_in_use(machine, profiles)
    if len(locked) == 1:
        return locked[0], "perfil em uso na máquina", profiles

    attempts = []
    for label, query in (("quser", query_sessions_quser), ("WMI", query_sessions_cim)):
        try:
            names = query(machine)
        except Exception as e:
            attempts.append(f"{label}: {e}")
            continue
        if not names:
            attempts.append(f"{label}: nenhuma sessão aberta")
            continue
        for name in names:
            folder = match_profile_folder(name, profiles)
            if folder and (not locked or folder in locked):
                return folder, f"sessão ativa ({label})", profiles
        attempts.append(f"{label}: {', '.join(names)} sem pasta correspondente em C:\\Users")

    if locked:
        return newest_profile(machine, locked), "perfil em uso mais recente", profiles
    raise RuntimeError("Nenhum usuário logado encontrado.\n" + "\n".join(attempts))


# ---------------------------------------------------------------------------
# Cópia
# ---------------------------------------------------------------------------

def create_hidden_process(cmd, encoding: str):
    return subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        text=True,
        encoding=encoding,
        errors="replace",
        bufsize=1,
        shell=False,
        **_hidden_flags(),
    )


def classify_issue_message(code: str, detail: str) -> str:
    if code in LOCKED_ERROR_CODES:
        return "Arquivo em uso por outro processo."
    if code in NETWORK_ERROR_CODES:
        return "Falha de rede durante a leitura. O arquivo foi pulado."
    if code == "TIMEOUT":
        return detail or "Tempo limite atingido. O arquivo foi pulado."
    if code == "CANCELLED":
        return "Cópia cancelada pelo usuário."
    return detail or "Falha ao copiar o item."


def parse_robocopy_issue(raw_line: str, stage: str):
    text = raw_line.strip()
    m = ERROR_FILE_RE.search(text) or ERROR_DIR_RE.search(text)
    if m:
        return CopyIssue(code=m.group(1), path=m.group(2).strip(), detail="", stage=stage)
    return None


def estimate_timeout_seconds(file_path: str, size_bytes: int | None) -> int:
    ext = os.path.splitext(file_path)[1].lower()
    base = 20 if ext not in BINARY_EXTENSIONS else 120
    if size_bytes is None:
        return base
    mb = max(1, int(size_bytes / (1024 * 1024)))
    # ponytail: assume ~0,7 MB/s no pior caso, teto de 1 h por arquivo; links muito lentos precisam de teto maior.
    return max(base, min(3600, 10 + math.ceil(mb * 1.5)))


def safe_relpath(path: str, root: str) -> str:
    try:
        return os.path.relpath(path, root)
    except ValueError:
        return os.path.basename(path)


class UiBridge:
    def __init__(self):
        self.queue = queue.Queue()

    def emit(self, *payload):
        self.queue.put(payload)

    def call(self, fn):
        """Executa fn na thread da interface (Tk não é thread-safe)."""
        self.emit("call", fn)

    def log(self, message: str):
        self.emit("log", message)

    def status(self, message: str):
        self.emit("status", message)

    def current_mode(self, mode: str):
        self.emit("current_mode", mode)

    def current_progress(self, value: int):
        self.emit("current_progress", max(0, min(100, int(value))))

    def overall_progress(self, value: int):
        self.emit("overall_progress", max(0, min(100, int(value))))

    def current_detail(self, message: str):
        self.emit("current_detail", message)

    def overall_detail(self, message: str):
        self.emit("overall_detail", message)

    def done(self, status: str, title: str, message: str, folder: str | None):
        self.emit("done", status, title, message, folder)


class Logger:
    def __init__(self, ui: UiBridge):
        self.ui = ui
        self.lines = []
        self.lock = threading.Lock()

    def _write(self, level: str, message: str):
        line = f"[{now_str()}] [{level}] {message}\n"
        with self.lock:
            self.lines.append(line)
        self.ui.log(line)

    def info(self, message: str):
        self._write("INFO", message)

    def ok(self, message: str):
        self._write("OK", message)

    def warn(self, message: str):
        self._write("AVISO", message)

    def error(self, message: str):
        self._write("ERRO", message)

    def section(self, title: str):
        sep = "=" * 88
        block = f"\n{sep}\n{title}\n{sep}\n"
        with self.lock:
            self.lines.append(block)
        self.ui.log(block)

    def save(self, filepath: str):
        ensure_dir(os.path.dirname(filepath))
        with self.lock:
            data = list(self.lines)
        with open(filepath, "w", encoding="utf-8") as f:
            f.writelines(data)


class ProcessRegistry:
    def __init__(self):
        self.lock = threading.Lock()
        self.processes: set[subprocess.Popen] = set()

    def add(self, proc: subprocess.Popen):
        with self.lock:
            self.processes.add(proc)

    def remove(self, proc: subprocess.Popen):
        with self.lock:
            self.processes.discard(proc)

    def terminate_all(self):
        # Mata só os robocopy iniciados por este programa (antes: taskkill em TODOS os robocopy da máquina).
        with self.lock:
            procs = list(self.processes)
        for proc in procs:
            try:
                if proc.poll() is None:
                    proc.kill()
            except Exception:
                pass


class CancelController:
    def __init__(self):
        self.event = threading.Event()

    def request_cancel(self):
        self.event.set()

    def raise_if_cancelled(self):
        if self.event.is_set():
            raise UserCancelledCopy()


def build_copy_plan(machine_name: str, username: str, base_destination: str, type_search_enabled: bool = False,
                    allowed_extensions: set[str] | None = None, include_rfb: bool = True):
    machine = normalize_machine_name(machine_name)
    remote_profile = rf"\\{machine}\C$\Users\{username}"
    if not os.path.exists(remote_profile):
        raise FileNotFoundError(f"Perfil não encontrado: {remote_profile}")

    job_root = os.path.join(base_destination, f"{machine}_{username}")
    ensure_dir(job_root)
    plan: list[PlanItem] = []
    notes: list[str] = []

    if type_search_enabled and allowed_extensions:
        plan.append(PlanItem(
            label=f"Busca Global por Extensões ({', '.join(sorted(allowed_extensions))})",
            source=remote_profile,
            destination=os.path.join(job_root, "Arquivos_Filtrados_Por_Tipo"),
            mode="type_filtered_dir",
        ))
        return remote_profile, job_root, plan, notes

    for label, folder_name in STANDARD_FOLDERS.items():
        source = os.path.join(remote_profile, folder_name)
        if os.path.exists(source):
            plan.append(PlanItem(label=label, source=source, destination=os.path.join(job_root, label), mode="fast_dir"))

    for od_folder in find_onedrive_folders(remote_profile):
        source = os.path.join(remote_profile, od_folder)
        safe_name = od_folder.replace(":", "_").replace("\\", "_").replace("/", "_")
        plan.append(PlanItem(label=od_folder, source=source, destination=os.path.join(job_root, safe_name), mode="per_file"))

    if include_rfb:
        rfb_source = rf"\\{machine}\C$\{RFB_FOLDER}"
        if os.path.isdir(rfb_source):
            plan.append(PlanItem(label=RFB_FOLDER, source=rfb_source, destination=os.path.join(job_root, RFB_FOLDER), mode="fast_dir"))
        else:
            notes.append(f"C:\\{RFB_FOLDER} não existe na máquina remota; etapa ignorada.")

    return remote_profile, job_root, plan, notes


def iter_files(source: str):
    for root, _, filenames in os.walk(source):
        for name in filenames:
            yield os.path.join(root, name)


def summarize_robocopy_exit(exit_code: int):
    if exit_code in (0, 1):
        return True, False, "Etapa concluída com sucesso."
    if 2 <= exit_code <= 7:
        return True, True, f"Etapa concluída com ressalvas. Código do robocopy: {exit_code}."
    return False, False, f"Etapa falhou. Código do robocopy: {exit_code}."


def update_overall_step_progress(ui: UiBridge, completed_steps: int, total_steps: int):
    percent = 0 if total_steps <= 0 else int((completed_steps * 100) / total_steps)
    ui.overall_progress(percent)
    ui.overall_detail(f"{completed_steps} de {total_steps} etapa(s) concluída(s)")


def run_fast_directory_copy(item: PlanItem, logger: Logger, ui: UiBridge, controller: CancelController,
                            registry: ProcessRegistry) -> StepResult:
    ensure_dir(item.destination)
    result = StepResult(label=item.label, mode=item.mode)
    cmd = ["robocopy", item.source, item.destination] + FAST_ROBOCOPY_FLAGS

    logger.section(f"Etapa: {item.label}")
    logger.info("Modo: rápido por pasta")
    logger.info(f"Origem: {item.source}")
    logger.info(f"Destino: {item.destination}")
    logger.info(f"Comando: {subprocess.list2cmdline(cmd)}")

    ui.current_mode("indeterminate")
    ui.current_detail(f"Copiando a pasta {item.label}…")

    proc = create_hidden_process(cmd, oem_encoding())
    registry.add(proc)
    current_issue = None
    try:
        for line in proc.stdout:
            controller.raise_if_cancelled()
            line = line.rstrip("\r\n")
            issue = parse_robocopy_issue(line, item.label)
            if issue:
                current_issue = issue
                result.issues.append(issue)
                logger.error(f"{item.label}: item com erro -> {issue.path} (código {issue.code})")
            elif current_issue and line.strip():
                current_issue.detail = line.strip()
                logger.warn(f"{item.label}: motivo -> {classify_issue_message(current_issue.code, current_issue.detail)}")
                current_issue = None
        exit_code = proc.wait(timeout=10)
        # Processo morto pelo cancelamento sai com código 1, que pareceria sucesso.
        controller.raise_if_cancelled()
    except UserCancelledCopy:
        registry.terminate_all()
        raise
    finally:
        registry.remove(proc)

    ok, warning, message = summarize_robocopy_exit(exit_code)
    result.success = ok
    result.warning = warning or bool(result.issues)
    result.skipped = len(result.issues)

    ui.current_mode("determinate")
    ui.current_progress(100)
    ui.current_detail("Etapa concluída")

    if ok and not result.warning:
        logger.ok(f"{item.label}: {message}")
    elif ok:
        logger.warn(f"{item.label}: {message}")
    else:
        logger.error(f"{item.label}: {message}")
    return result


def run_copy_one_file(file_path: str, source_root: str, dest_root: str, stage: str,
                      controller: CancelController, registry: ProcessRegistry):
    controller.raise_if_cancelled()
    relative_path = safe_relpath(file_path, source_root)
    source_dir = os.path.dirname(file_path)
    dest_dir = os.path.join(dest_root, os.path.dirname(relative_path))
    filename = os.path.basename(file_path)
    ensure_dir(dest_dir)

    try:
        size_bytes = os.path.getsize(file_path)
    except OSError:
        size_bytes = None

    timeout = estimate_timeout_seconds(file_path, size_bytes)
    cmd = ["robocopy", source_dir, dest_dir, filename] + SINGLE_FILE_FLAGS
    proc = create_hidden_process(cmd, oem_encoding())
    registry.add(proc)
    timed_out = threading.Event()

    def on_timeout():
        timed_out.set()
        try:
            proc.kill()
        except Exception:
            pass

    # O readline bloqueia; antes o tempo limite nunca disparava. Agora um timer mata o processo travado.
    watchdog = threading.Timer(timeout, on_timeout)
    watchdog.daemon = True
    watchdog.start()
    output_lines = []
    current_issue = None
    issue = None
    try:
        for line in proc.stdout:
            controller.raise_if_cancelled()
            stripped = line.rstrip("\r\n")
            output_lines.append(stripped)
            parsed = parse_robocopy_issue(stripped, stage)
            if parsed:
                current_issue = issue = parsed
            elif current_issue and stripped.strip():
                current_issue.detail = stripped.strip()
                current_issue = None
        exit_code = proc.wait(timeout=10)
        controller.raise_if_cancelled()
    except UserCancelledCopy:
        registry.terminate_all()
        raise
    finally:
        watchdog.cancel()
        registry.remove(proc)

    if timed_out.is_set():
        return False, CopyIssue(code="TIMEOUT", path=file_path, detail="Tempo limite excedido.", stage=stage), output_lines
    if exit_code in (0, 1):
        return True, None, output_lines
    if issue is None:
        issue = CopyIssue(code=str(exit_code), path=file_path, detail="Falha ao copiar o arquivo.", stage=stage)
    elif not issue.path:
        issue.path = file_path
    return False, issue, output_lines


def _copy_file_list(item: PlanItem, files, dest_for, logger: Logger, ui: UiBridge, controller: CancelController,
                    registry: ProcessRegistry, verb: str) -> StepResult:
    result = StepResult(label=item.label, mode=item.mode)
    processed = copied = skipped = 0
    for file_path in files:
        controller.raise_if_cancelled()
        processed += 1
        ui.current_mode("indeterminate")
        ui.current_detail(f"{verb} {os.path.basename(file_path)}")
        ok, issue, _lines = run_copy_one_file(file_path, item.source, dest_for(file_path), item.label, controller, registry)
        if ok:
            copied += 1
        else:
            skipped += 1
            if issue is None:
                issue = CopyIssue(code="UNKNOWN", path=file_path, detail="Falha ao copiar o arquivo.", stage=item.label)
            issue.detail = classify_issue_message(issue.code, issue.detail)
            result.issues.append(issue)
            logger.error(f"{item.label}: arquivo pulado -> {issue.path} (código {issue.code})")
            logger.warn(f"{item.label}: motivo -> {issue.detail}")
        if processed % 25 == 0:
            logger.info(f"{item.label}: progresso parcial | processados: {processed} | copiados: {copied} | pulados: {skipped}")

    result.processed, result.copied, result.skipped = processed, copied, skipped
    result.success = True
    result.warning = skipped > 0
    ui.current_mode("determinate")
    ui.current_progress(100)
    ui.current_detail("Etapa concluída")
    return result


def run_per_file_copy(item: PlanItem, logger: Logger, ui: UiBridge, controller: CancelController,
                      registry: ProcessRegistry) -> StepResult:
    ensure_dir(item.destination)
    logger.section(f"Etapa: {item.label}")
    logger.info("Modo: arquivo por arquivo com descarte rápido em caso de erro")
    logger.info(f"Origem: {item.source}")
    logger.info(f"Destino: {item.destination}")
    ui.current_mode("indeterminate")
    ui.current_detail("Listando arquivos da etapa…")

    result = _copy_file_list(item, iter_files(item.source), lambda _p: item.destination,
                             logger, ui, controller, registry, "Copiando")
    if result.processed == 0:
        logger.ok(f"{item.label}: pasta sem arquivos.")
    elif result.warning:
        logger.warn(f"{item.label}: etapa concluída com ressalvas. Copiados: {result.copied}. Pulados: {result.skipped}.")
    else:
        logger.ok(f"{item.label}: etapa concluída com sucesso. Arquivos copiados: {result.copied}.")
    return result


def run_type_filtered_copy(item: PlanItem, logger: Logger, ui: UiBridge, controller: CancelController,
                           registry: ProcessRegistry, allowed_extensions: set[str]) -> StepResult:
    ensure_dir(item.destination)
    logger.section(f"Etapa: {item.label}")
    logger.info("Modo: busca global por tipo de arquivo no perfil")
    logger.info(f"Origem raiz: {item.source}")
    logger.info(f"Destino: {item.destination}")
    logger.info(f"Extensões permitidas: {', '.join(sorted(allowed_extensions))}")
    ui.current_mode("indeterminate")
    ui.current_detail("Varrendo o perfil do usuário…")

    files = (p for p in iter_files(item.source) if os.path.splitext(p)[1].lower() in allowed_extensions)
    dest_for = lambda p: os.path.join(item.destination, os.path.splitext(p)[1].lstrip(".").upper())  # noqa: E731
    result = _copy_file_list(item, files, dest_for, logger, ui, controller, registry, "Copiando")
    if result.processed == 0:
        logger.ok(f"{item.label}: nenhum arquivo encontrado com as extensões especificadas.")
    elif result.warning:
        logger.warn(f"{item.label}: concluído com ressalvas. Copiados: {result.copied}. Pulados: {result.skipped}.")
    else:
        logger.ok(f"{item.label}: concluído com sucesso. Arquivos copiados: {result.copied}.")
    return result


def copy_user_data(machine_name: str, username: str, base_destination: str, ui: UiBridge,
                   controller: CancelController, registry: ProcessRegistry, type_search_enabled: bool = False,
                   allowed_extensions: set[str] | None = None, include_rfb: bool = True):
    remote_profile, job_root, plan, notes = build_copy_plan(
        machine_name, username, base_destination, type_search_enabled, allowed_extensions, include_rfb)
    if not plan:
        raise RuntimeError("Nenhuma pasta encontrada para copiar no perfil selecionado.")

    log_path = os.path.join(job_root, "_logs", f"log_copia_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
    logger = Logger(ui)
    job = JobResult(machine=normalize_machine_name(machine_name), user=username, destination_root=job_root,
                    log_path=log_path, planned_steps=len(plan))

    logger.section("Resumo inicial")
    logger.info(f"Máquina: {job.machine}")
    logger.info(f"Usuário: {job.user}")
    logger.info(f"Origem do perfil: {remote_profile}")
    logger.info(f"Destino base: {job_root}")
    logger.info(f"Etapas encontradas: {len(plan)} ({', '.join(i.label for i in plan)})")
    for note in notes:
        logger.warn(note)
    logger.info(f"Log detalhado: {log_path}")

    update_overall_step_progress(ui, 0, len(plan))
    ui.current_mode("indeterminate")
    ui.current_detail("Preparando a primeira etapa…")

    try:
        for index, item in enumerate(plan, start=1):
            controller.raise_if_cancelled()
            logger.info(f"Iniciando etapa {index}/{len(plan)}: {item.label}")
            ui.status(f"Copiando {item.label} ({index} de {len(plan)})")
            if item.mode == "per_file":
                step_result = run_per_file_copy(item, logger, ui, controller, registry)
            elif item.mode == "type_filtered_dir":
                step_result = run_type_filtered_copy(item, logger, ui, controller, registry, allowed_extensions)
            else:
                step_result = run_fast_directory_copy(item, logger, ui, controller, registry)
            job.steps.append(step_result)
            update_overall_step_progress(ui, len(job.steps), len(plan))
    except UserCancelledCopy:
        job.cancelled = True
        registry.terminate_all()
        logger.section("Cancelamento")
        logger.warn("Cópia cancelada pelo usuário.")
        logger.info(f"Etapas concluídas antes do cancelamento: {len(job.steps)}/{len(plan)}")
        return job
    except Exception as e:
        logger.error(f"Falha inesperada: {e}")
        raise
    finally:
        # Salva o log em qualquer saída, inclusive erro inesperado.
        try:
            if not job.cancelled and len(job.steps) == len(plan):
                write_final_summary(logger, job)
            logger.save(log_path)
        except OSError as e:
            ui.log(f"[{now_str()}] [ERRO] Não foi possível salvar o log: {e}\n")
    return job


def write_final_summary(logger: Logger, job: JobResult):
    logger.section("Resumo final")
    logger.info(f"Etapas concluídas sem falha: {job.ok_steps}")
    logger.info(f"Etapas com aviso: {job.warning_steps}")
    logger.info(f"Etapas com falha: {job.failed_steps}")
    logger.info(f"Arquivos processados: {job.processed_files}")
    logger.info(f"Arquivos copiados: {job.copied_files}")
    logger.info(f"Arquivos pulados: {job.skipped_files}")
    if job.skipped_files:
        logger.warn("Itens com problema registrados no log:")
        for step in job.steps:
            for issue in step.issues:
                logger.warn(f"Etapa={issue.stage} | código={issue.code} | caminho={issue.path} | detalhe={issue.detail}")


# ---------------------------------------------------------------------------
# Visual: paleta clara e suave, cantos arredondados com antialiasing
# ---------------------------------------------------------------------------

BG = "#F3F4F9"
CARD = "#FFFFFF"
CARD_LINE = "#E8EAF2"
FIELD = "#F6F7FB"
LINE = "#DFE3EC"
TEXT = "#1E2333"
MUTED = "#626A7E"
SOFT_TEXT = "#6F768A"
ACCENT = "#576BD6"
ACCENT_SOFT = "#E9EDFD"
ACCENT_TEXT = "#3B4FB4"
ACCENT_RING = "#A9B6F1"
PERI = "#93A6F4"
MINT = "#7FCDA8"
MINT_SOFT = "#E4F5EC"
MINT_TEXT = "#22704B"
PEACH_SOFT = "#FDF0E1"
PEACH_TEXT = "#94540F"
ROSE_SOFT = "#FDE9EC"
ROSE_TEXT = "#AE3549"
LILAC = "#C8B6F4"
TRACK = "#E9EBF3"
SEG_TRACK = "#EEF0F6"
DISABLED_FILL = "#EFF0F4"
DISABLED_TEXT = "#A3A9B8"
SHADOW_RGB = (38, 46, 84)

TONES = {
    "idle": ("#EEF0F5", MUTED, "#A7ADBD"),
    "busy": (ACCENT_SOFT, ACCENT_TEXT, ACCENT),
    "ok": (MINT_SOFT, MINT_TEXT, "#3FA574"),
    "warn": (PEACH_SOFT, PEACH_TEXT, "#E0954A"),
    "err": (ROSE_SOFT, ROSE_TEXT, "#DB5E72"),
}

SCALE = 1.0
F = {}


def px(v) -> int:
    return int(round(v * SCALE))


def init_theme(root: tk.Tk):
    global SCALE
    SCALE = root.winfo_fpixels("1i") / 96.0
    fams = set(tkfont.families(root))

    def pick(*names):
        return next((n for n in names if n in fams), "Segoe UI")
    display = pick("Segoe UI Variable Display Semib", "Segoe UI Semibold")
    text = pick("Segoe UI Variable Text", "Segoe UI")
    text_sb = pick("Segoe UI Variable Text Semibold", "Segoe UI Semibold")
    icons = pick("Segoe Fluent Icons", "Segoe MDL2 Assets")
    F.update(
        title=(display, 18), status=(display, 13), section=(display, 12),
        body=(text, 10), body_sb=(text_sb, 10), btn=(text_sb, 10), caption=(text, 9), small=(text, 9),
        mono=("Consolas", 9), icon=(icons, 10),
    )


def _rgb(h: str):
    h = h.lstrip("#")
    return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))


def _hex(c) -> str:
    return "#%02x%02x%02x" % tuple(max(0, min(255, int(round(v)))) for v in c)


def _mix(a, b, t: float):
    return (a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t)


def mix(a: str, b: str, t: float) -> str:
    return _hex(_mix(_rgb(a), _rgb(b), t))


def _clamp(v: float) -> float:
    return 0.0 if v < 0 else 1.0 if v > 1 else v


def _box_sample(X, Y, w, h, r, fill, bg, border, bw, shadow):
    """Cor e cobertura do pixel (X, Y) de um retângulo arredondado w×h, via distância com sinal."""
    hw, hh = w / 2.0, h / 2.0

    def sdf(x, y):
        qx = abs(x - hw) - hw + r
        qy = abs(y - hh) - hh + r
        return math.hypot(max(qx, 0.0), max(qy, 0.0)) + min(max(qx, qy), 0.0) - r

    col, cov = bg, 0.0
    if shadow:
        dy, sigma, alpha = shadow
        a = alpha * 0.5 * math.erfc(sdf(X, Y - dy) / (sigma * 1.41421356))
        col, cov = _mix(col, SHADOW_RGB, a), a
    d = sdf(X, Y)
    edge = _clamp(0.5 - d)
    if border is not None:
        col = _mix(col, border, edge)
        col = _mix(col, fill, _clamp(0.5 - d - bw))
    else:
        col = _mix(col, fill, edge)
    return col, max(cov, edge)


_TILES = {}


def paint_box(cv: tk.Canvas, x0, y0, x1, y1, r, fill, bg, tag, border=None, bw=1.0, shadow=None, margin=0):
    """Desenha um retângulo arredondado suave: 4 cantos em imagem (com cache) + faixas de 1 px + miolo."""
    x0, y0, x1, y1 = int(round(x0)), int(round(y0)), int(round(x1)), int(round(y1))
    w, h = x1 - x0, y1 - y0
    if w <= 0 or h <= 0:
        return
    r = max(0.0, min(float(r), w / 2.0, h / 2.0))
    fill_c, bg_c = _rgb(fill), _rgb(bg)
    border_c = _rgb(border) if border else None
    m = int(margin)
    tile = int(math.ceil(r)) + m + (int(math.ceil(shadow[0])) if shadow else 0) + 1
    ow, oh = w + 2 * m, h + 2 * m
    tx, ty = min(tile, ow), min(tile, oh)
    ox, oy = x0 - m, y0 - m

    def sample(i, j):
        return _box_sample(i - m + 0.5, j - m + 0.5, w, h, r, fill_c, bg_c, border_c, bw, shadow)

    key = (w if w < 2 * tile else -1, h if h < 2 * tile else -1, round(r, 2), m, fill, bg, border, bw, shadow, tx, ty)
    for idx, (cx, cy) in enumerate(((0, 0), (ow - tx, 0), (0, oh - ty), (ow - tx, oh - ty))):
        img = _TILES.get(key + (idx,))
        if img is None:
            img = tk.PhotoImage(master=cv, width=tx, height=ty)
            rows, clear = [], []
            for j in range(ty):
                row = []
                for i in range(tx):
                    col, cov = sample(cx + i, cy + j)
                    row.append(_hex(col))
                    if cov < 0.004:
                        clear.append((i, j))
                rows.append("{" + " ".join(row) + "}")
            img.put(" ".join(rows))
            for i, j in clear:
                img.transparency_set(i, j, True)
            _TILES[key + (idx,)] = img
        cv.create_image(ox + cx, oy + cy, image=img, anchor="nw", tags=tag)

    def runs(values):
        start, prev = 0, None
        for k, v in enumerate(values + [object()]):
            if k and v != prev:
                if prev is not None:
                    yield start, k, prev
                start = k
            prev = v

    def colour(i, j):
        col, cov = sample(i, j)
        return _hex(col) if cov >= 0.004 else None

    if ow - 2 * tx > 0:
        for j0, j1 in ((0, ty), (oh - ty, oh)):
            for a, b, c in runs([colour(ow // 2, j) for j in range(j0, j1)]):
                cv.create_rectangle(ox + tx, oy + j0 + a, ox + ow - tx, oy + j0 + b, fill=c, width=0, tags=tag)
    if oh - 2 * ty > 0:
        for i0, i1 in ((0, tx), (ow - tx, ow)):
            for a, b, c in runs([colour(i, oh // 2) for i in range(i0, i1)]):
                cv.create_rectangle(ox + i0 + a, oy + ty, ox + i0 + b, oy + oh - ty, fill=c, width=0, tags=tag)
        if ow - 2 * tx > 0:
            cv.create_rectangle(ox + tx, oy + ty, ox + ow - tx, oy + oh - ty, fill=fill, width=0, tags=tag)


def resource_path(name: str) -> str:
    """Arquivo ao lado do script, ou dentro do .exe do PyInstaller."""
    return os.path.join(getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__))), name)


def _png_chunks(data: bytes):
    i = 8
    while i < len(data):
        n = struct.unpack(">I", data[i:i + 4])[0]
        yield data[i + 4:i + 8], data[i + 8:i + 8 + n]
        i += 12 + n


def _decode_rgba_png(data: bytes):
    """Decodifica PNG RGBA 8 bits sem entrelaçamento (formato do pc.ico) em linhas de bytes."""
    w, h, depth, ctype, _c, _f, interlace = struct.unpack(">IIBBBBB", data[16:29])
    if (depth, ctype, interlace) != (8, 6, 0):
        raise ValueError("PNG fora do formato RGBA 8 bits")
    raw = zlib.decompress(b"".join(body for kind, body in _png_chunks(data) if kind == b"IDAT"))
    stride, rows, prev, pos = w * 4, [], bytes(w * 4), 0
    for _ in range(h):
        kind, line = raw[pos], bytearray(raw[pos + 1:pos + 1 + stride])
        pos += 1 + stride
        for x in range(stride) if kind else ():
            a = line[x - 4] if x >= 4 else 0
            b = prev[x]
            if kind == 1:
                line[x] = (line[x] + a) & 255
            elif kind == 2:
                line[x] = (line[x] + b) & 255
            elif kind == 3:
                line[x] = (line[x] + (a + b) // 2) & 255
            else:
                c = prev[x - 4] if x >= 4 else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                line[x] = (line[x] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        rows.append(line)
        prev = line
    return w, h, rows


def _encode_rgba_png(size: int, pixels: bytes) -> bytes:
    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    scan = b"".join(b"\0" + pixels[y * size * 4:(y + 1) * size * 4] for y in range(size))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(scan)) + chunk(b"IEND", b""))


_ICON_SRC = None


def load_app_icon(master, size: int) -> tk.PhotoImage:
    """pc.ico (um PNG de 512 px) reduzido para size×size por média de área, mantendo a transparência suave."""
    global _ICON_SRC
    if _ICON_SRC is None:
        with open(resource_path("pc.ico"), "rb") as f:
            _ICON_SRC = _decode_rgba_png(f.read())
    w, h, rows = _ICON_SRC
    out = bytearray()
    for ty in range(size):
        y0, y1 = ty * h // size, max(ty * h // size + 1, (ty + 1) * h // size)
        for tx in range(size):
            x0, x1 = tx * w // size, max(tx * w // size + 1, (tx + 1) * w // size)
            r = g = b = a = 0
            for row in rows[y0:y1]:
                for i in range(x0 * 4, x1 * 4, 4):
                    al = row[i + 3]
                    r += row[i] * al
                    g += row[i + 1] * al
                    b += row[i + 2] * al
                    a += al
            n = (y1 - y0) * (x1 - x0)
            out += bytes((r // a, g // a, b // a, a // n) if a else (0, 0, 0, 0))
    return tk.PhotoImage(master=master, data=_encode_rgba_png(size, bytes(out)), format="png")


def tint_titlebar(root: tk.Tk):
    """Windows 11: barra de título na mesma cor do fundo."""
    try:
        hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
        for attr, colour in ((35, BG), (34, CARD_LINE), (36, TEXT)):
            r, g, b = _rgb(colour)
            value = ctypes.c_int(r | (g << 8) | (b << 16))
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(value), 4)
    except Exception:
        pass


def shorten(text: str, limit: int = 70) -> str:
    return text if len(text) <= limit else text[: limit // 2 - 1] + "…" + text[-(limit // 2 - 1):]


# ---------------------------------------------------------------------------
# Componentes
# ---------------------------------------------------------------------------

class Card(tk.Canvas):
    """Superfície arredondada com sombra suave; o conteúdo vai em .body."""

    def __init__(self, master, outer=BG, fill=CARD, border=CARD_LINE, radius=14, pad=18, margin=8,
                 shadow=(2, 6, 0.06), expand=False):
        super().__init__(master, bg=outer, highlightthickness=0, bd=0, height=1)
        self.outer, self.fill, self.border = outer, fill, border
        self.radius, self.pad, self.m = px(radius), px(pad), px(margin)
        self.shadow = (px(shadow[0]), px(shadow[1]), shadow[2]) if shadow else None
        self.expand = expand
        self.body = tk.Frame(self, bg=fill)
        inset = self.m + self.pad
        self.win = self.create_window(inset, inset, window=self.body, anchor="nw")
        self.bind("<Configure>", self._on_resize)
        if not expand:
            # O conteúdo fora da área visível não recebe <Configure>; o after_idle faz o primeiro ajuste.
            self.body.bind("<Configure>", self._fit)
            self.after_idle(self._fit)

    def _fit(self, _e=None):
        h = self.body.winfo_reqheight() + 2 * (self.m + self.pad)
        if int(self.cget("height")) != h:
            self.configure(height=h)

    def _on_resize(self, e):
        inset = self.m + self.pad
        self.itemconfigure(self.win, width=max(1, e.width - 2 * inset))
        if self.expand:
            self.itemconfigure(self.win, height=max(1, e.height - 2 * inset))
        self.delete("bg")
        paint_box(self, self.m, self.m, e.width - self.m, e.height - self.m, self.radius, self.fill, self.outer, "bg",
                  border=self.border, shadow=self.shadow, margin=self.m)
        self.tag_lower("bg")


class Control(tk.Canvas):
    """Base de controles desenhados: hover, clique, foco de teclado, desabilitado e animação."""

    def __init__(self, master, width, height, bg=CARD, interactive=True):
        super().__init__(master, width=width, height=height, bg=bg, highlightthickness=0, bd=0,
                         takefocus=1 if interactive else 0, cursor="hand2" if interactive else "")
        self.bg = bg
        self.hover = self.pressed = self.focused = False
        self.enabled = True
        self.pos = 0.0
        self._anim = None
        self.bind("<Configure>", lambda e: self.redraw())
        if interactive:
            self.bind("<Enter>", lambda e: self._set(hover=True))
            self.bind("<Leave>", lambda e: self._set(hover=False, pressed=False))
            self.bind("<ButtonPress-1>", lambda e: self.enabled and self._set(pressed=True))
            self.bind("<ButtonRelease-1>", self._release)
            self.bind("<FocusIn>", lambda e: self._set(focused=True))
            self.bind("<FocusOut>", lambda e: self._set(focused=False))
            self.bind("<KeyPress-space>", lambda e: self.enabled and self.activate(None))
            self.bind("<Return>", lambda e: self.enabled and self.activate(None))

    def _set(self, **kw):
        self.__dict__.update(kw)
        self.redraw()

    def _release(self, e):
        was = self.pressed
        self._set(pressed=False)
        if was and self.enabled and 0 <= e.x < self.winfo_width() and 0 <= e.y < self.winfo_height():
            self.activate(e)

    def size(self):
        w, h = self.winfo_width(), self.winfo_height()
        if w < 2:
            w, h = int(self.cget("width")), int(self.cget("height"))
        return w, h

    def redraw(self):
        self.delete("all")
        self.draw(*self.size())

    def draw(self, w, h):
        pass

    def activate(self, event):
        pass

    def set_enabled(self, on: bool):
        self.enabled = on
        self.configure(cursor="hand2" if on else "", takefocus=1 if on else 0)
        self.redraw()

    def glide(self, target: float, ms: int = 200):
        if self._anim:
            self.after_cancel(self._anim)
        start, t0 = self.pos, time.perf_counter()

        def step():
            t = min(1.0, (time.perf_counter() - t0) * 1000 / ms)
            self.pos = start + (target - start) * (1 - (1 - t) ** 3)
            self.redraw()
            self._anim = self.after(12, step) if t < 1 else None
        step()

    def ring(self):
        return ACCENT_RING if self.focused and self.enabled else None


class RoundButton(Control):
    KINDS = {
        "primary": (ACCENT, "#FFFFFF"),
        "tinted": (ACCENT_SOFT, ACCENT_TEXT),
        "plain": ("#EEF0F5", TEXT),
        "white": ("#FFFFFF", TEXT),
        "danger": (ROSE_SOFT, ROSE_TEXT),
    }

    def __init__(self, master, text, command, kind="tinted", bg=CARD, width=None, height=34):
        self.text, self.command, self.kind = text, command, kind
        self.font = F["btn"]
        w = width or tkfont.Font(font=self.font).measure(text) + px(30)
        super().__init__(master, px(w) if width else w, px(height), bg=bg)

    def draw(self, w, h):
        fill, fg = self.KINDS[self.kind]
        if not self.enabled:
            fill, fg = DISABLED_FILL, DISABLED_TEXT
        elif self.pressed or self.hover:
            target = "#000000" if self.kind == "primary" else fg
            fill = mix(fill, target, (0.16 if self.pressed else 0.08))
        paint_box(self, 0, 0, w, h, min(px(10), h / 2), fill, self.bg, "b", border=self.ring(), bw=px(2))
        self.create_text(w / 2, h / 2, text=self.text, fill=fg, font=self.font)

    def set_text(self, text):
        self.text = text
        self.redraw()

    def activate(self, event):
        self.command()


class Field(tk.Canvas):
    """Campo de texto arredondado, com ícone opcional à direita."""

    def __init__(self, master, variable, bg=CARD, trailing=None, on_trailing=None, height=36):
        h = px(height)
        super().__init__(master, height=h, bg=bg, highlightthickness=0, bd=0, width=px(120), cursor="xterm")
        self.bg, self.trailing, self.on_trailing = bg, trailing, on_trailing
        self.focused, self.enabled = False, True
        self.entry = tk.Entry(self, textvariable=variable, relief="flat", bd=0, highlightthickness=0, bg=FIELD, fg=TEXT,
                              font=F["body"], insertbackground=ACCENT, insertwidth=max(1, px(2)),
                              selectbackground=ACCENT_SOFT, selectforeground=TEXT,
                              disabledbackground=FIELD, disabledforeground=SOFT_TEXT)
        self.win = self.create_window(px(12), h // 2, window=self.entry, anchor="w")
        self.entry.bind("<FocusIn>", lambda e: self._focus(True))
        self.entry.bind("<FocusOut>", lambda e: self._focus(False))
        self.bind("<Button-1>", lambda e: self.enabled and self.entry.focus_set())
        self.bind("<Configure>", lambda e: self.redraw())

    def _focus(self, on):
        self.focused = on
        self.redraw()

    def redraw(self):
        w, h = self.winfo_width(), self.winfo_height()
        if w < 2:
            return
        self.delete("b")
        border = ACCENT_RING if self.focused else LINE
        paint_box(self, 0, 0, w, h, px(9), FIELD, self.bg, "b", border=border, bw=px(1.5) if self.focused else 1)
        self.tag_lower("b")
        trail = px(34) if self.trailing else 0
        self.itemconfigure(self.win, width=max(10, w - px(24) - trail))
        if self.trailing:
            colour = MUTED if self.enabled else DISABLED_TEXT
            self.create_text(w - px(20), h / 2, text=self.trailing, font=F["icon"], fill=colour, tags=("b", "trail"))
            self.tag_bind("trail", "<Button-1>", lambda e: self.enabled and self.on_trailing())
            self.tag_bind("trail", "<Enter>", lambda e: self.configure(cursor="hand2"))
            self.tag_bind("trail", "<Leave>", lambda e: self.configure(cursor="xterm"))

    def set_enabled(self, on: bool):
        self.enabled = on
        self.entry.configure(state="normal" if on else "disabled")
        self.redraw()


class Toggle(Control):
    def __init__(self, master, variable: tk.BooleanVar, bg=CARD):
        self.var = variable
        super().__init__(master, px(44), px(26), bg=bg)
        self.pos = 1.0 if variable.get() else 0.0
        variable.trace_add("write", lambda *a: self.glide(1.0 if self.var.get() else 0.0, 180))

    def draw(self, w, h):
        step = round(self.pos * 8) / 8  # cores quantizadas para limitar o cache de cantos
        track = mix("#E1E4EC", MINT if self.enabled else "#C9E6D7", step)
        paint_box(self, 0, 0, w, h, h / 2, track, self.bg, "t", border=self.ring(), bw=px(2))
        d = h - px(4)
        x = px(2) + self.pos * (w - d - px(4))
        paint_box(self, x, px(2), x + d, px(2) + d, d / 2, "#FFFFFF", track, "k", shadow=(px(1), max(1, px(1)), 0.18), margin=px(1))

    def activate(self, event):
        self.var.set(not self.var.get())


class Chip(Control):
    def __init__(self, master, text, variable: tk.BooleanVar, bg=CARD):
        self.text, self.var = text, variable
        w = tkfont.Font(font=F["body_sb"]).measure(text) + px(28)
        super().__init__(master, w, px(30), bg=bg)
        variable.trace_add("write", lambda *a: self.redraw())

    def draw(self, w, h):
        on = self.var.get()
        fill, fg, border = (ACCENT_SOFT, ACCENT_TEXT, None) if on else (CARD, MUTED, LINE)
        if not self.enabled:
            fg = DISABLED_TEXT
        elif self.hover:
            fill = mix(fill, ACCENT_TEXT, 0.06)
        paint_box(self, 0, 0, w, h, h / 2, fill, self.bg, "c", border=self.ring() or border, bw=px(2) if self.focused else 1)
        self.create_text(w / 2, h / 2, text=self.text, fill=fg, font=F["body_sb"] if on else F["body"])

    def activate(self, event):
        self.var.set(not self.var.get())


class Segmented(Control):
    def __init__(self, master, options, variable: tk.StringVar, bg=CARD):
        self.options, self.var = options, variable
        super().__init__(master, px(300), px(36), bg=bg)
        self.pos = float(self._index())
        variable.trace_add("write", lambda *a: self.glide(float(self._index()), 220))
        self.bind("<Left>", lambda e: self.enabled and self._go(self._index() - 1))
        self.bind("<Right>", lambda e: self.enabled and self._go(self._index() + 1))

    def _index(self):
        values = [v for v, _ in self.options]
        return values.index(self.var.get()) if self.var.get() in values else 0

    def _go(self, i):
        self.var.set(self.options[i % len(self.options)][0])

    def draw(self, w, h):
        n, inset = len(self.options), px(3)
        paint_box(self, 0, 0, w, h, px(10), SEG_TRACK, self.bg, "t", border=self.ring(), bw=px(2))
        seg = (w - 2 * inset) / n
        x = inset + self.pos * seg
        paint_box(self, x, inset, x + seg, h - inset, px(8), "#FFFFFF", SEG_TRACK, "s",
                  shadow=(px(1), max(1, px(1.5)), 0.10), margin=px(2))
        current = self._index()
        for i, (_, label) in enumerate(self.options):
            fg = (TEXT if i == current else MUTED) if self.enabled else DISABLED_TEXT
            self.create_text(inset + seg * (i + 0.5), h / 2, text=label, fill=fg,
                             font=F["body_sb"] if i == current else F["body"])

    def activate(self, event):
        if event is None:
            self._go(self._index() + 1)
        else:
            self._go(int(event.x / max(1, self.size()[0] / len(self.options))))


class Progress(Control):
    def __init__(self, master, colour, bg=CARD):
        super().__init__(master, px(200), px(8), bg=bg, interactive=False)
        self.colour = colour
        self.indeterminate = False
        self.phase = 0.0
        self._tick = None

    def draw(self, w, h):
        paint_box(self, 0, 0, w, h, h / 2, TRACK, self.bg, "t")
        if self.indeterminate:
            seg = w * 0.3
            xa = -seg + (self.phase % 1.0) * (w + seg)
            a, b = max(0, xa), min(w, xa + seg)
            if b - a >= 2:
                paint_box(self, a, 0, b, h, h / 2, self.colour, TRACK, "f")
        elif self.pos > 0.001:
            paint_box(self, 0, 0, max(h, w * self.pos), h, h / 2, self.colour, TRACK, "f")

    def set_value(self, percent: float):
        self.glide(max(0.0, min(1.0, percent / 100.0)), 260)

    def start(self):
        if self.indeterminate:
            return
        self.indeterminate = True
        last = time.perf_counter()

        def tick():
            nonlocal last
            now = time.perf_counter()
            self.phase += (now - last) / 1.4
            last = now
            self.redraw()
            self._tick = self.after(16, tick)
        tick()

    def stop(self):
        if self._tick:
            self.after_cancel(self._tick)
            self._tick = None
        self.indeterminate = False
        self.redraw()


class StatusPill(Control):
    def __init__(self, master, bg=BG):
        super().__init__(master, px(90), px(28), bg=bg, interactive=False)
        self.text, self.tone = "Pronto", "idle"

    def set(self, text, tone):
        self.text, self.tone = text, tone
        self.configure(width=tkfont.Font(font=F["body_sb"]).measure(text) + px(40))
        self.redraw()

    def draw(self, w, h):
        fill, fg, dot = TONES[self.tone]
        paint_box(self, 0, 0, w, h, h / 2, fill, self.bg, "p")
        d = px(8)
        paint_box(self, px(12), (h - d) / 2, px(12) + d, (h + d) / 2, d / 2, dot, fill, "d")
        self.create_text(px(26), h / 2, text=self.text, fill=fg, font=F["body_sb"], anchor="w")


class ThinScrollbar(Control):
    def __init__(self, master, target: tk.Text, bg=FIELD):
        super().__init__(master, px(10), px(50), bg=bg, interactive=False)
        self.target, self.first, self.last = target, 0.0, 1.0
        self._drag = None
        self.bind("<ButtonPress-1>", self._press)
        self.bind("<B1-Motion>", self._move)
        self.bind("<Enter>", lambda e: self._set(hover=True))
        self.bind("<Leave>", lambda e: self._set(hover=False))

    def set(self, first, last):
        self.first, self.last = float(first), float(last)
        self.redraw()

    def draw(self, w, h):
        if self.first <= 0 and self.last >= 1:
            return
        y0 = self.first * h
        y1 = max(y0 + px(28), self.last * h)
        if y1 > h:
            y0, y1 = h - (y1 - y0), h
        paint_box(self, px(2), y0, w - px(2), y1, (w - px(4)) / 2, "#B9BFCD" if self.hover else "#D3D7E1", self.bg, "th")

    def _press(self, e):
        h = max(1, self.size()[1])
        if self.first * h <= e.y <= self.last * h:
            self._drag = (e.y, self.first)
        else:
            self._drag = None
            self.target.yview_moveto(max(0.0, e.y / h - (self.last - self.first) / 2))

    def _move(self, e):
        if self._drag:
            y, first = self._drag
            self.target.yview_moveto(first + (e.y - y) / max(1, self.size()[1]))


def text_label(master, text="", font="body", fg=TEXT, bg=CARD, **kw):
    return tk.Label(master, text=text, font=F[font], fg=fg, bg=bg, bd=0, padx=0, pady=0, anchor="w", justify="left", **kw)


# ---------------------------------------------------------------------------
# Aplicativo
# ---------------------------------------------------------------------------

LOG_LINE_RE = re.compile(r"^\[\d\d/\d\d/\d{4} (\d\d:\d\d:\d\d)\] \[(\w+)\] (.*)$", re.DOTALL)


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(f"Coletor de Perfil Remoto v{APP_VERSION}")
        self.root.configure(bg=BG)
        self.root.geometry(f"{px(1120)}x{px(800)}")
        self.root.minsize(px(980), px(720))

        self.ui = UiBridge()
        self.controller = CancelController()
        self.registry = ProcessRegistry()
        self.is_copying = False
        self.busy = False
        self.force_close_after_cancel = False
        self.users: list[str] = []
        self.last_folder = None

        self.machine_var = tk.StringVar()
        self.user_var = tk.StringVar()
        self.dest_var = tk.StringVar()
        self.mode_var = tk.StringVar(value="full")
        self.rfb_var = tk.BooleanVar(value=True)
        self.ext_vars = {ext: tk.BooleanVar(value=ext in (".docx", ".pdf", ".xlsx")) for ext in (".docx", ".pdf", ".xlsx", ".txt", ".zip")}
        self.custom_ext_var = tk.StringVar()

        self.build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(100, self.process_ui_queue)

    # ----- construção -----
    def build_ui(self):
        outer = tk.Frame(self.root, bg=BG)
        outer.pack(fill="both", expand=True, padx=px(16), pady=(px(10), px(14)))

        header = tk.Frame(outer, bg=BG)
        header.pack(fill="x", padx=px(10), pady=(0, px(4)))
        self.set_window_icon()
        try:
            self.header_icon = load_app_icon(self.root, px(44))
            tk.Label(header, image=self.header_icon, bg=BG, bd=0).pack(side="left")
        except (OSError, ValueError, tk.TclError):
            pass  # sem o pc.ico o cabe\u00E7alho fica s\u00F3 com o t\u00EDtulo
        titles = tk.Frame(header, bg=BG)
        titles.pack(side="left", padx=(px(12), 0))
        text_label(titles, "Coletor de Perfil", "title", TEXT, BG).pack(anchor="w")
        text_label(titles, "Copia o perfil de um usuário de outra máquina pela rede.", "body", MUTED, BG).pack(anchor="w")
        self.pill = StatusPill(header)
        self.pill.pack(side="right")
        self.pill.set("Pronto", "idle")

        content = tk.Frame(outer, bg=BG)
        content.pack(fill="both", expand=True, pady=(px(6), 0))
        content.columnconfigure(1, weight=1)
        content.rowconfigure(0, weight=1)
        left = tk.Frame(content, bg=BG, width=px(460))
        left.grid(row=0, column=0, sticky="ns")
        left.pack_propagate(False)
        right = tk.Frame(content, bg=BG)
        right.grid(row=0, column=1, sticky="nsew")

        self._build_source(left)
        self._build_destination(left)
        self._build_options(left)
        self._build_actions(left)
        self._build_progress(right)

    def set_window_icon(self):
        """Janela e barra de tarefas com o mesmo ícone do .exe (pc.ico)."""
        try:
            if getattr(sys, "frozen", False):
                self.root.iconbitmap(default=sys.executable)  # ícone embutido pelo PyInstaller, multi-tamanho
                return
            self.window_icons = [load_app_icon(self.root, s) for s in (64, 32)]
            self.root.iconphoto(True, *self.window_icons)
        except (OSError, ValueError, tk.TclError):
            pass  # fica o ícone padrão do Tk

    def _section(self, body, title):
        text_label(body, title, "section").pack(anchor="w", pady=(0, px(10)))

    def _caption(self, body, text, top=0):
        text_label(body, text, "caption", MUTED).pack(anchor="w", pady=(top, px(6)))

    def _build_source(self, parent):
        card = Card(parent)
        card.pack(fill="x")
        body = card.body
        self._section(body, "Origem")
        self._caption(body, "Nome ou IP da máquina")
        row = tk.Frame(body, bg=CARD)
        row.pack(fill="x")
        self.machine_field = Field(row, self.machine_var)
        self.machine_field.pack(side="left", fill="x", expand=True)
        self.machine_field.entry.bind("<Return>", lambda e: self.detect_user())
        self.btn_detect = RoundButton(row, "Detectar logado", self.detect_user, "tinted", width=136, height=36)
        self.btn_detect.pack(side="left", padx=(px(8), 0))

        self._caption(body, "Usuário", top=px(14))
        row = tk.Frame(body, bg=CARD)
        row.pack(fill="x")
        self.user_field = Field(row, self.user_var, trailing="\uE70D", on_trailing=self.show_user_menu)
        self.user_field.pack(side="left", fill="x", expand=True)
        self.user_field.entry.bind("<Down>", lambda e: self.show_user_menu())
        self.btn_list = RoundButton(row, "Listar usuários", self.load_users, "plain", width=136, height=36)
        self.btn_list.pack(side="left", padx=(px(8), 0))

        self.source_hint = text_label(body, "Detectar logado acha quem está usando a máquina agora.", "small", MUTED,
                                      wraplength=px(390))
        self.source_hint.pack(anchor="w", pady=(px(10), 0))

    def _build_destination(self, parent):
        card = Card(parent)
        card.pack(fill="x")
        body = card.body
        self._section(body, "Destino")
        self._caption(body, "Pasta local onde a cópia será salva")
        row = tk.Frame(body, bg=CARD)
        row.pack(fill="x")
        self.dest_field = Field(row, self.dest_var)
        self.dest_field.pack(side="left", fill="x", expand=True)
        self.btn_browse = RoundButton(row, "Escolher…", self.select_destination, "plain", width=136, height=36)
        self.btn_browse.pack(side="left", padx=(px(8), 0))

    def _build_options(self, parent):
        card = Card(parent)
        card.pack(fill="x")
        body = card.body
        self._section(body, "O que copiar")
        self.segmented = Segmented(body, [("full", "Perfil completo"), ("type", "Por tipo de arquivo")], self.mode_var)
        self.segmented.pack(fill="x")

        self.panel_full = tk.Frame(body, bg=CARD)
        text_label(self.panel_full, "Área de Trabalho, Documentos, Downloads, Imagens, Vídeos, Músicas e as pastas do OneDrive.",
                   "small", MUTED, wraplength=px(390)).pack(anchor="w", pady=(px(14), px(12)))
        tk.Frame(self.panel_full, bg=CARD_LINE, height=1).pack(fill="x")
        row = tk.Frame(self.panel_full, bg=CARD)
        row.pack(fill="x", pady=(px(12), 0))
        info = tk.Frame(row, bg=CARD)
        info.pack(side="left", fill="x", expand=True)
        text_label(info, "Incluir Arquivos de Programas RFB", "body_sb").pack(anchor="w")
        text_label(info, rf"C:\{RFB_FOLDER}", "small", MUTED).pack(anchor="w")
        self.rfb_toggle = Toggle(row, self.rfb_var)
        self.rfb_toggle.pack(side="right")

        self.panel_type = tk.Frame(body, bg=CARD)
        self._caption(self.panel_type, "Tipos procurados em todo o perfil", top=px(14))
        chips = tk.Frame(self.panel_type, bg=CARD)
        chips.pack(anchor="w")
        self.chips = []
        for ext, var in self.ext_vars.items():
            chip = Chip(chips, ext, var)
            chip.pack(side="left", padx=(0, px(6)))
            self.chips.append(chip)
        self._caption(self.panel_type, "Outras extensões, separadas por vírgula (ex.: .jpg, .pst)", top=px(12))
        self.custom_ext_field = Field(self.panel_type, self.custom_ext_var)
        self.custom_ext_field.pack(fill="x")

        self.mode_var.trace_add("write", lambda *a: self._show_mode_panel())
        self._show_mode_panel()

    def _show_mode_panel(self):
        full = self.mode_var.get() == "full"
        (self.panel_type if full else self.panel_full).pack_forget()
        (self.panel_full if full else self.panel_type).pack(fill="x")

    def _build_actions(self, parent):
        actions = tk.Frame(parent, bg=BG)
        actions.pack(side="bottom", fill="x", padx=px(8), pady=(px(4), px(8)))
        self.action_hint = text_label(actions, "", "small", ROSE_TEXT, BG, wraplength=px(420))
        self.action_row = row = tk.Frame(actions, bg=BG)
        row.pack(fill="x")
        self.btn_start = RoundButton(row, "Iniciar cópia", self.start_copy, "primary", bg=BG, height=44)
        self.btn_start.pack(side="left", fill="x", expand=True)
        self.btn_cancel = RoundButton(row, "Cancelar", self.cancel_copy, "danger", bg=BG, width=120, height=44)

    def _build_progress(self, parent):
        card = Card(parent, expand=True)
        card.pack(fill="both", expand=True)
        body = card.body
        self._section(body, "Andamento")
        self.status_lbl = text_label(body, "Pronto para começar", "status")
        self.status_lbl.pack(anchor="w")
        self.detail_lbl = text_label(body, "Informe a máquina, o usuário e a pasta de destino.", "small", MUTED)
        self.detail_lbl.pack(anchor="w", pady=(px(2), px(16)))

        self._caption(body, "Etapa atual")
        self.progress_current = Progress(body, PERI)
        self.progress_current.pack(fill="x")

        row = tk.Frame(body, bg=CARD)
        row.pack(fill="x", pady=(px(16), px(6)))
        text_label(row, "Progresso geral", "caption", MUTED).pack(side="left")
        self.overall_pct = text_label(row, "0%", "caption", MUTED)
        self.overall_pct.pack(side="right")
        self.progress_overall = Progress(body, MINT)
        self.progress_overall.pack(fill="x")
        self.overall_lbl = text_label(body, "Nenhuma etapa ainda", "small", MUTED)
        self.overall_lbl.pack(anchor="w", pady=(px(6), 0))

        self.banner_slot = tk.Frame(body, bg=CARD)
        self.banner_slot.pack(fill="x")
        self.banner = None

        self._caption(body, "Registro", top=px(18))
        box = Card(body, outer=CARD, fill=FIELD, border=LINE, radius=12, pad=10, margin=0, shadow=None, expand=True)
        box.pack(fill="both", expand=True)
        self.log_text = tk.Text(box.body, wrap="word", height=6, font=F["mono"], bg=FIELD, fg=TEXT, relief="flat", bd=0,
                                highlightthickness=0, padx=px(4), pady=px(2), spacing1=px(1), spacing3=px(1),
                                selectbackground=ACCENT_SOFT, selectforeground=TEXT, insertwidth=0, cursor="arrow")
        scroll = ThinScrollbar(box.body, self.log_text)
        scroll.pack(side="right", fill="y")
        self.log_text.pack(side="left", fill="both", expand=True)
        self.log_text.configure(yscrollcommand=scroll.set)
        self.log_text.tag_configure("ts", foreground=SOFT_TEXT)
        self.log_text.tag_configure("h", font=F["body_sb"], foreground=ACCENT_TEXT, spacing1=px(8), spacing3=px(4))
        for level, colour in (("INFO", MUTED), ("OK", MINT_TEXT), ("AVISO", PEACH_TEXT), ("ERRO", ROSE_TEXT)):
            self.log_text.tag_configure("lv_" + level, foreground=colour, font=(F["mono"][0], F["mono"][1], "bold"))
        self.log_text.configure(state="disabled")

    # ----- estados -----
    def append_log(self, text: str):
        t = self.log_text
        t.configure(state="normal")
        if text.lstrip("\n").startswith("="):
            title = next((l for l in text.splitlines() if l.strip() and set(l.strip()) != {"="}), "")
            t.insert("end", title + "\n", "h")
        else:
            m = LOG_LINE_RE.match(text.rstrip("\n"))
            if m:
                t.insert("end", m.group(1) + "  ", "ts")
                t.insert("end", m.group(2), "lv_" + m.group(2) if m.group(2) in ("INFO", "OK", "AVISO", "ERRO") else ())
                t.insert("end", "  " + m.group(3) + "\n")
            else:
                t.insert("end", text)
        t.configure(state="disabled")
        t.see("end")

    def log(self, level: str, message: str):
        self.append_log(f"[{now_str()}] [{level}] {message}\n")

    def set_source_hint(self, text, tone="idle"):
        self.source_hint.configure(text=text, fg={"idle": MUTED, "ok": MINT_TEXT, "err": ROSE_TEXT, "busy": ACCENT_TEXT}[tone])

    def set_controls_state(self, enabled: bool):
        for w in (self.machine_field, self.user_field, self.dest_field, self.custom_ext_field):
            w.set_enabled(enabled)
        for w in (self.btn_detect, self.btn_list, self.btn_browse, self.btn_start, self.segmented, self.rfb_toggle, *self.chips):
            w.set_enabled(enabled)

    def process_ui_queue(self):
        try:
            while True:
                payload = self.ui.queue.get_nowait()
                kind = payload[0]
                if kind == "call":
                    payload[1]()
                elif kind == "log":
                    self.append_log(payload[1])
                elif kind == "status":
                    self.status_lbl.configure(text=payload[1])
                elif kind == "current_mode":
                    if payload[1] == "indeterminate":
                        self.progress_current.start()
                    else:
                        self.progress_current.stop()
                elif kind == "current_progress":
                    self.progress_current.set_value(payload[1])
                elif kind == "overall_progress":
                    self.progress_overall.set_value(payload[1])
                    self.overall_pct.configure(text=f"{payload[1]}%")
                elif kind == "current_detail":
                    self.detail_lbl.configure(text=shorten(payload[1]))
                elif kind == "overall_detail":
                    self.overall_lbl.configure(text=payload[1])
                elif kind == "done":
                    self.finish_copy(*payload[1:])
        except queue.Empty:
            pass
        self.root.after(80, self.process_ui_queue)

    # ----- ações: origem -----
    def _machine_or_hint(self):
        try:
            return normalize_machine_name(self.machine_var.get())
        except ValueError as e:
            self.set_source_hint("Informe o nome ou IP da máquina." if not self.machine_var.get().strip() else str(e), "err")
            self.machine_field.entry.focus_set()
            return None

    def _run_lookup(self, button, busy_text, work, on_ok):
        if self.busy or self.is_copying:
            return
        machine = self._machine_or_hint()
        if not machine:
            return
        self.busy = True
        original = button.text
        self.set_controls_state(False)
        button.set_text(busy_text)
        self.set_source_hint(f"Consultando {machine}…", "busy")

        def worker():
            try:
                result = work(machine)
                self.ui.call(lambda: on_ok(machine, result))
            except Exception as e:
                msg = str(e)
                self.ui.call(lambda: (self.set_source_hint(msg.splitlines()[0], "err"), self.log("ERRO", msg)))
            finally:
                def restore():
                    self.busy = False
                    button.set_text(original)
                    self.set_controls_state(True)
                self.ui.call(restore)

        threading.Thread(target=worker, daemon=True).start()

    def load_users(self):
        def on_ok(machine, users):
            self.users = users
            if users and self.user_var.get() not in users:
                self.user_var.set(users[0])
            self.set_source_hint(f"{len(users)} perfil(is) em {machine}. Clique na seta para escolher.", "ok" if users else "err")
            self.log("OK", f"{len(users)} usuário(s) encontrado(s) em {machine}: {', '.join(users)}")
        self._run_lookup(self.btn_list, "Listando…", get_remote_users, on_ok)

    def detect_user(self):
        def on_ok(machine, result):
            user, how, profiles = result
            self.users = profiles
            self.user_var.set(user)
            self.set_source_hint(f"{user} está logado em {machine} ({how}).", "ok")
            self.log("OK", f"Usuário logado em {machine}: {user} ({how})")
        self._run_lookup(self.btn_detect, "Detectando…", detect_logged_user, on_ok)

    def show_user_menu(self):
        if not self.users:
            self.set_source_hint("Use Listar usuários ou Detectar logado para carregar os perfis.", "err")
            return
        menu = tk.Menu(self.root, tearoff=0, font=F["body"], bg=CARD, fg=TEXT, activebackground=ACCENT_SOFT,
                       activeforeground=TEXT, bd=0, relief="flat")
        for user in self.users:
            menu.add_radiobutton(label=user, variable=self.user_var, value=user)
        field = self.user_field
        menu.tk_popup(field.winfo_rootx(), field.winfo_rooty() + field.winfo_height() + px(4))

    def select_destination(self):
        folder = filedialog.askdirectory(title="Selecione a pasta de destino")
        if folder:
            self.dest_var.set(os.path.normpath(folder))

    # ----- ações: cópia -----
    def _hint(self, text):
        self.action_hint.configure(text=text)
        if text:
            self.action_hint.pack(anchor="w", pady=(0, px(6)), before=self.action_row)
        else:
            self.action_hint.pack_forget()

    def start_copy(self):
        if self.is_copying or self.busy:
            return
        self._hint("")
        machine = self._machine_or_hint()
        user = self.user_var.get().strip()
        dest = self.dest_var.get().strip()
        if not machine:
            return self._hint("Informe a máquina de origem.")
        if not user:
            self.user_field.entry.focus_set()
            return self._hint("Escolha o usuário: use Detectar logado ou Listar usuários.")
        if not dest:
            self.dest_field.entry.focus_set()
            return self._hint("Escolha a pasta de destino.")

        type_search = self.mode_var.get() == "type"
        allowed_exts = set()
        if type_search:
            allowed_exts = {ext for ext, var in self.ext_vars.items() if var.get()}
            for part in self.custom_ext_var.get().split(","):
                p = part.strip().lower()
                if p:
                    allowed_exts.add(p if p.startswith(".") else "." + p)
            if not allowed_exts:
                return self._hint("Marque ao menos um tipo de arquivo.")
        include_rfb = self.rfb_var.get()

        self.controller = CancelController()
        self.is_copying = True
        self.force_close_after_cancel = False
        self.set_controls_state(False)
        self.btn_cancel.set_enabled(True)
        self.btn_cancel.pack(side="left", padx=(px(8), 0))
        self._clear_banner()
        self.progress_current.stop()
        self.progress_current.pos = 0
        self.progress_overall.pos = 0
        self.progress_overall.redraw()
        self.overall_pct.configure(text="0%")
        self.pill.set("Copiando", "busy")
        self.status_lbl.configure(text="Iniciando cópia…")
        self.detail_lbl.configure(text=f"{machine} · {user}")
        self.overall_lbl.configure(text="Montando a lista de etapas…")
        self.log("INFO", f"Solicitação de {'cópia por tipo' if type_search else 'cópia completa'} iniciada.")

        def worker():
            try:
                job = copy_user_data(machine, user, dest, self.ui, self.controller, self.registry,
                                     type_search, allowed_exts, include_rfb)
                if job.cancelled:
                    self.ui.done("cancelled", "Cópia cancelada",
                                 f"{len(job.steps)} de {job.planned_steps} etapas concluídas antes do cancelamento.",
                                 job.destination_root)
                    return
                clean = job.warning_steps == 0 and job.failed_steps == 0
                lines = [f"{job.ok_steps} de {job.planned_steps} etapas sem problemas"]
                if job.warning_steps:
                    lines.append(f"{job.warning_steps} com aviso")
                if job.failed_steps:
                    lines.append(f"{job.failed_steps} com falha")
                if job.processed_files:
                    lines.append(f"{job.copied_files} arquivo(s) copiados, {job.skipped_files} pulados")
                self.ui.done("success" if clean else "warning",
                             "Cópia concluída" if clean else "Cópia concluída com ressalvas",
                             " · ".join(lines) + f"\nLog: {job.log_path}", job.destination_root)
            except Exception as e:
                self.ui.done("error", "A cópia não foi concluída", str(e), None)

        threading.Thread(target=worker, daemon=True).start()

    def _clear_banner(self):
        if self.banner:
            self.banner.destroy()
            self.banner = None

    def _show_banner(self, tone, title, message, folder):
        self._clear_banner()
        fill, fg, _dot = TONES[tone]
        self.banner = Card(self.banner_slot, outer=CARD, fill=fill, border=None, radius=12, pad=14, margin=0, shadow=None)
        self.banner.pack(fill="x", pady=(px(16), 0))
        b = self.banner.body
        text_label(b, title, "body_sb", fg, fill).pack(anchor="w")
        text_label(b, message, "small", fg, fill, wraplength=px(520)).pack(anchor="w", pady=(px(2), 0))
        if folder and os.path.isdir(folder):
            RoundButton(b, "Abrir pasta", lambda: os.startfile(folder), "white", bg=fill, height=30).pack(anchor="w", pady=(px(10), 0))

    def finish_copy(self, status: str, title: str, message: str, folder):
        self.is_copying = False
        self.registry.terminate_all()
        self.progress_current.stop()
        self.btn_cancel.pack_forget()
        self.set_controls_state(True)
        if status == "cancelled" and self.force_close_after_cancel:
            self.root.after(150, self.root.destroy)
            return
        tone = {"success": "ok", "warning": "warn", "cancelled": "idle", "error": "err"}[status]
        pill = {"success": "Concluído", "warning": "Concluído com avisos", "cancelled": "Cancelado", "error": "Erro"}[status]
        self.pill.set(pill, tone)
        self.status_lbl.configure(text=title)
        self.detail_lbl.configure(text="Detalhes no registro abaixo.")
        self._show_banner(tone, title, message, folder)
        self.log({"error": "ERRO", "warning": "AVISO"}.get(status, "OK" if status == "success" else "AVISO"), f"{title}. {message}")
        self.root.bell()

    def cancel_copy(self):
        if not self.is_copying:
            return
        self.controller.request_cancel()
        self.btn_cancel.set_enabled(False)
        self.pill.set("Cancelando", "warn")
        self.status_lbl.configure(text="Cancelando cópia…")
        self.detail_lbl.configure(text="Encerrando os processos do robocopy")
        self.log("AVISO", "Solicitação de cancelamento recebida.")
        self.registry.terminate_all()

    def on_close(self):
        if self.is_copying:
            if not messagebox.askyesno("Encerrar", "Há uma cópia em andamento. Deseja cancelar e fechar o programa?"):
                return
            self.force_close_after_cancel = True
            self.cancel_copy()
            self.root.after(3000, self.force_destroy_if_still_running)
            return
        self.root.destroy()

    def force_destroy_if_still_running(self):
        if self.is_copying:
            self.registry.terminate_all()
        self.root.destroy()


def main():
    if os.name != "nt":
        print("Este script foi feito para Windows.", file=sys.stderr)
        sys.exit(1)
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # texto nítido em telas com escala
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass
    root = tk.Tk()
    root.withdraw()
    init_theme(root)
    App(root)
    root.deiconify()
    root.update_idletasks()
    tint_titlebar(root)
    root.mainloop()


if __name__ == "__main__":
    main()
