import os
import re
import sys
import time
import math
import queue
import ctypes
import locale
import shutil
import signal
import subprocess
import threading
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

EXCLUDED_PROFILES = {
    "All Users",
    "Default",
    "Default User",
    "DefaultAppPool",
    "Public",
    "Administrador",
    "admin",
    "WDAGUtilityAccount",
}

STANDARD_FOLDERS = {
    "Desktop": "Desktop",
    "Documents": "Documents",
    "Downloads": "Downloads",
    "Pictures": "Pictures",
    "Videos": "Videos",
    "Music": "Music",
}

FAST_ROBOCOPY_FLAGS = [
    "/E",
    "/MT:16",
    "/R:0",
    "/W:0",
    "/COPY:DAT",
    "/DCOPY:T",
    "/XJ",
    "/NP",
    "/NFL",
    "/NDL",
    "/NJH",
    "/NJS",
]

SINGLE_FILE_FLAGS = [
    "/R:0",
    "/W:0",
    "/COPY:DAT",
    "/DCOPY:T",
    "/XJ",
    "/NP",
    "/NJH",
    "/NJS",
]

ERROR_FILE_RE = re.compile(r"ERRO\s+(\d+).*?Copiando Arquivo\s+(.+)$", re.IGNORECASE)
ERROR_DIR_RE = re.compile(r"ERRO\s+(\d+).*?Copiando Diret[óo]rio\s+(.+)$", re.IGNORECASE)
NETWORK_ERROR_CODES = {"64", "121", "53", "67"}
LOCKED_ERROR_CODES = {"32"}
BINARY_EXTENSIONS = {".pst", ".ost", ".iso", ".mp4", ".zip", ".7z", ".rar", ".bak", ".vhd", ".vhdx"}


class UserCancelledCopy(Exception):
    pass


@dataclass
class PlanItem:
    label: str
    source: str
    destination: str
    mode: str  # fast_dir | per_file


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
    return machine_name.strip().lstrip("\\").strip()


def remote_users_root(machine_name: str) -> str:
    machine = normalize_machine_name(machine_name)
    return rf"\\{machine}\C$\Users"


def get_remote_users(machine_name: str):
    users_root = remote_users_root(machine_name)
    if not os.path.exists(users_root):
        raise FileNotFoundError(
            f"Não foi possível acessar {users_root}. Verifique rede, SMB, firewall e permissões administrativas."
        )

    users = []
    for entry in os.listdir(users_root):
        full_path = os.path.join(users_root, entry)
        if os.path.isdir(full_path) and entry not in EXCLUDED_PROFILES:
            users.append(entry)
    return sorted(users, key=str.lower)


def find_onedrive_folders(user_profile_path: str):
    found = []
    try:
        for entry in os.listdir(user_profile_path):
            full_path = os.path.join(user_profile_path, entry)
            if os.path.isdir(full_path) and entry.lower().startswith("onedrive"):
                found.append(entry)
    except OSError:
        pass
    return sorted(found, key=str.lower)


def detect_logged_user_wmic(machine_name: str):
    machine = normalize_machine_name(machine_name)
    cmd = ["wmic", f"/node:{machine}", "computersystem", "get", "username", "/value"]
    result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20)
    if result.returncode != 0:
        return None
    for line in result.stdout.splitlines():
        line = line.strip()
        if line.lower().startswith("username="):
            value = line.split("=", 1)[1].strip()
            if value and "\\" in value:
                return value.split("\\", 1)[1]
    return None


def detect_logged_user_powershell(machine_name: str):
    machine = normalize_machine_name(machine_name)
    script = (
        "$u = Get-CimInstance Win32_ComputerSystem -ComputerName '{}' | Select-Object -ExpandProperty UserName; "
        "if ($u) {{ Write-Output $u }}"
    ).format(machine.replace("'", "''"))
    cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script]
    result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=25)
    if result.returncode != 0:
        return None
    value = result.stdout.strip()
    if value and "\\" in value:
        return value.split("\\", 1)[1]
    return None


def detect_logged_user(machine_name: str):
    for detector in (detect_logged_user_wmic, detect_logged_user_powershell):
        try:
            user = detector(machine_name)
            if user:
                return user
        except Exception:
            continue
    return None


def detect_text_encoding() -> str:
    return locale.getpreferredencoding(False) or "cp1252"


def create_hidden_process(cmd, encoding: str):
    startupinfo = None
    creationflags = 0
    if os.name == "nt":
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startupinfo.wShowWindow = 0
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        text=True,
        encoding=encoding,
        errors="replace",
        bufsize=1,
        universal_newlines=True,
        shell=False,
        startupinfo=startupinfo,
        creationflags=creationflags,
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
    m = ERROR_FILE_RE.search(text)
    if m:
        return CopyIssue(code=m.group(1), path=m.group(2).strip(), detail="", stage=stage)
    m = ERROR_DIR_RE.search(text)
    if m:
        return CopyIssue(code=m.group(1), path=m.group(2).strip(), detail="", stage=stage)
    return None


def estimate_timeout_seconds(file_path: str, size_bytes: int | None) -> int:
    ext = os.path.splitext(file_path)[1].lower()
    base = 20 if ext not in BINARY_EXTENSIONS else 120
    if size_bytes is None:
        return base
    mb = max(1, int(size_bytes / (1024 * 1024)))
    return max(base, min(600, 10 + math.ceil(mb * 1.5)))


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

    def done(self, status: str, message: str):
        self.emit("done", status, message)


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
        with self.lock:
            procs = list(self.processes)
        for proc in procs:
            try:
                if proc.poll() is None:
                    proc.kill()
            except Exception:
                pass
        if os.name == "nt":
            try:
                subprocess.run(["taskkill", "/F", "/IM", "robocopy.exe"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            except Exception:
                pass
        with self.lock:
            self.processes = {p for p in self.processes if p.poll() is None}


class CancelController:
    def __init__(self):
        self.event = threading.Event()

    def request_cancel(self):
        self.event.set()

    def raise_if_cancelled(self):
        if self.event.is_set():
            raise UserCancelledCopy()


def build_copy_plan(machine_name: str, username: str, base_destination: str, type_search_enabled: bool = False, allowed_extensions: set[str] = None):
    machine = normalize_machine_name(machine_name)
    remote_profile = rf"\\{machine}\C$\Users\{username}"
    if not os.path.exists(remote_profile):
        raise FileNotFoundError(f"Perfil não encontrado: {remote_profile}")

    job_root = os.path.join(base_destination, f"{machine}_{username}")
    ensure_dir(job_root)

    plan: list[PlanItem] = []

    # Se a busca por tipo de arquivo específica estiver ativa, fazemos varredura global por extensão
    if type_search_enabled and allowed_extensions:
        plan.append(PlanItem(
            label=f"Busca Global por Extensões ({', '.join(sorted(allowed_extensions))})",
            source=remote_profile,
            destination=os.path.join(job_root, "Arquivos_Filtrados_Por_Tipo"),
            mode="type_filtered_dir"
        ))
        return remote_profile, job_root, plan

    # Comportamento padrão v6.3
    for label, folder_name in STANDARD_FOLDERS.items():
        source = os.path.join(remote_profile, folder_name)
        if os.path.exists(source):
            plan.append(PlanItem(label=label, source=source, destination=os.path.join(job_root, label), mode="fast_dir"))

    for od_folder in find_onedrive_folders(remote_profile):
        source = os.path.join(remote_profile, od_folder)
        if os.path.exists(source):
            safe_name = od_folder.replace(":", "_").replace("\\", "_").replace("/", "_")
            plan.append(PlanItem(label=od_folder, source=source, destination=os.path.join(job_root, safe_name), mode="per_file"))

    return remote_profile, job_root, plan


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
    ui.overall_detail(f"{completed_steps}/{total_steps} etapa(s) concluída(s)")


def run_fast_directory_copy(item: PlanItem, logger: Logger, ui: UiBridge, controller: CancelController,
                            registry: ProcessRegistry) -> StepResult:
    ensure_dir(item.destination)
    result = StepResult(label=item.label, mode=item.mode)
    encoding = detect_text_encoding()
    cmd = ["robocopy", item.source, item.destination] + FAST_ROBOCOPY_FLAGS

    logger.section(f"Etapa: {item.label}")
    logger.info("Modo: rápido por pasta")
    logger.info(f"Origem: {item.source}")
    logger.info(f"Destino: {item.destination}")
    logger.info(f"Comando: {subprocess.list2cmdline(cmd)}")

    ui.status(f"Copiando {item.label}")
    ui.current_mode("indeterminate")
    ui.current_detail("Cópia em andamento...")

    proc = create_hidden_process(cmd, encoding)
    registry.add(proc)
    current_issue = None

    try:
        while True:
            controller.raise_if_cancelled()
            line = proc.stdout.readline() if proc.stdout else ""
            if line:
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
            elif proc.poll() is not None:
                break
            else:
                time.sleep(0.1)
        exit_code = proc.wait(timeout=3)
    except UserCancelledCopy:
        registry.terminate_all()
        raise
    finally:
        registry.remove(proc)

    ok, warning, message = summarize_robocopy_exit(exit_code)
    result.success = ok
    result.warning = warning or bool(result.issues)
    result.processed = 0
    result.copied = 0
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
    encoding = detect_text_encoding()
    cmd = ["robocopy", source_dir, dest_dir, filename] + SINGLE_FILE_FLAGS
    proc = create_hidden_process(cmd, encoding)
    registry.add(proc)
    started = time.time()
    output_lines = []
    current_issue = None
    issue = None

    try:
        while True:
            controller.raise_if_cancelled()
            line = proc.stdout.readline() if proc.stdout else ""
            if line:
                stripped = line.rstrip("\r\n")
                output_lines.append(stripped)
                parsed = parse_robocopy_issue(stripped, stage)
                if parsed:
                    current_issue = parsed
                    issue = parsed
                elif current_issue and stripped.strip():
                    current_issue.detail = stripped.strip()
                    issue = current_issue
                    current_issue = None
            elif proc.poll() is not None:
                break
            else:
                if time.time() - started > timeout:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    issue = CopyIssue(code="TIMEOUT", path=file_path, detail="Tempo limite excedido.", stage=stage)
                    return False, issue, output_lines
                time.sleep(0.1)
        exit_code = proc.wait(timeout=2)
    except UserCancelledCopy:
        registry.terminate_all()
        raise
    finally:
        registry.remove(proc)

    if exit_code in (0, 1):
        return True, None, output_lines
    if issue is None:
        issue = CopyIssue(code=str(exit_code), path=file_path, detail="Falha ao copiar o arquivo.", stage=stage)
    elif not issue.path:
        issue.path = file_path
    return False, issue, output_lines


def run_per_file_copy(item: PlanItem, logger: Logger, ui: UiBridge, controller: CancelController,
                      registry: ProcessRegistry) -> StepResult:
    ensure_dir(item.destination)
    result = StepResult(label=item.label, mode=item.mode)

    logger.section(f"Etapa: {item.label}")
    logger.info("Modo: arquivo por arquivo com descarte rápido em caso de erro")
    logger.info(f"Origem: {item.source}")
    logger.info(f"Destino: {item.destination}")

    ui.status(f"Copiando {item.label}")
    ui.current_mode("indeterminate")
    ui.current_detail("Listando arquivos da etapa...")

    processed = 0
    copied = 0
    skipped = 0

    had_any_file = False
    for file_path in iter_files(item.source):
        had_any_file = True
        controller.raise_if_cancelled()
        processed += 1
        short_name = os.path.basename(file_path)
        ui.current_mode("indeterminate")
        ui.current_detail(f"Arquivo atual: {short_name}")

        ok, issue, _lines = run_copy_one_file(file_path, item.source, item.destination, item.label, controller, registry)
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

    if not had_any_file:
        logger.ok(f"{item.label}: pasta sem arquivos.")

    result.processed = processed
    result.copied = copied
    result.skipped = skipped
    result.success = True
    result.warning = skipped > 0

    ui.current_mode("determinate")
    ui.current_progress(100)
    ui.current_detail("Etapa concluída")

    if result.warning:
        logger.warn(f"{item.label}: etapa concluída com ressalvas. Copiados: {copied}. Pulados: {skipped}.")
    else:
        logger.ok(f"{item.label}: etapa concluída com sucesso. Arquivos copiados: {copied}.")
    return result


def run_type_filtered_copy(item: PlanItem, logger: Logger, ui: UiBridge, controller: CancelController,
                             registry: ProcessRegistry, allowed_extensions: set[str]) -> StepResult:
    ensure_dir(item.destination)
    result = StepResult(label=item.label, mode=item.mode)

    logger.section(f"Etapa: {item.label}")
    logger.info("Modo: busca global por tipo de arquivo no perfil")
    logger.info(f"Origem raiz: {item.source}")
    logger.info(f"Destino: {item.destination}")
    logger.info(f"Extensões permitidas: {', '.join(sorted(allowed_extensions))}")

    ui.status(f"Buscando arquivos por tipo ({item.label})")
    ui.current_mode("indeterminate")
    ui.current_detail("Varrendo perfil do usuário...")

    processed = 0
    copied = 0
    skipped = 0

    had_any_file = False
    for file_path in iter_files(item.source):
        controller.raise_if_cancelled()
        ext = os.path.splitext(file_path)[1].lower()
        if ext not in allowed_extensions:
            continue

        had_any_file = True
        processed += 1
        short_name = os.path.basename(file_path)
        ui.current_mode("indeterminate")
        ui.current_detail(f"Copiando arquivo: {short_name}")

        sub_dest = os.path.join(item.destination, ext.lstrip('.').upper())
        ok, issue, _lines = run_copy_one_file(file_path, item.source, sub_dest, item.label, controller, registry)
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
            logger.info(f"{item.label}: progresso parcial | encontrados: {processed} | copiados: {copied} | pulados: {skipped}")

    if not had_any_file:
        logger.ok(f"{item.label}: nenhum arquivo encontrado com as extensões especificadas.")

    result.processed = processed
    result.copied = copied
    result.skipped = skipped
    result.success = True
    result.warning = skipped > 0

    ui.current_mode("determinate")
    ui.current_progress(100)
    ui.current_detail("Busca e cópia por tipo concluídas")

    if result.warning:
        logger.warn(f"{item.label}: concluído com ressalvas. Copiados: {copied}. Pulados: {skipped}.")
    else:
        logger.ok(f"{item.label}: concluído com sucesso. Arquivos copiados: {copied}.")
    return result


def copy_user_data(machine_name: str, username: str, base_destination: str, ui: UiBridge,
                   controller: CancelController, registry: ProcessRegistry, type_search_enabled: bool = False, allowed_extensions: set[str] = None):
    remote_profile, job_root, plan = build_copy_plan(machine_name, username, base_destination, type_search_enabled, allowed_extensions)
    if not plan:
        raise RuntimeError("Nenhuma pasta encontrada para copiar no perfil selecionado.")

    log_path = os.path.join(job_root, "_logs", f"log_copia_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
    logger = Logger(ui)
    job = JobResult(
        machine=normalize_machine_name(machine_name),
        user=username,
        destination_root=job_root,
        log_path=log_path,
        planned_steps=len(plan),
    )

    logger.section("Resumo inicial")
    logger.info(f"Máquina: {job.machine}")
    logger.info(f"Usuário: {job.user}")
    logger.info(f"Origem do perfil: {remote_profile}")
    logger.info(f"Destino base: {job_root}")
    logger.info(f"Etapas encontradas: {len(plan)}")
    logger.info(f"Log detalhado: {log_path}")
    logger.info("A cópia será iniciada imediatamente. Não há pré-contagem total de arquivos para evitar travamento em rede.")

    update_overall_step_progress(ui, 0, len(plan))
    ui.status("Iniciando cópia...")
    ui.current_mode("indeterminate")
    ui.current_detail("Preparando primeira etapa...")

    try:
        for index, item in enumerate(plan, start=1):
            controller.raise_if_cancelled()
            logger.info(f"Iniciando etapa {index}/{len(plan)}: {item.label}")
            ui.status(f"Copiando {item.label} ({index}/{len(plan)})")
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
        logger.save(log_path)
        return job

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

    logger.save(log_path)
    return job


class App:
    def __init__(self, root):
        self.root = root
        self.root.title("Coletor de Perfil Remoto v6.4")
        self.root.geometry("1024x780")

        self.ui = UiBridge()
        self.controller = CancelController()
        self.registry = ProcessRegistry()
        self.copy_thread = None
        self.is_copying = False
        self.force_close_after_cancel = False

        self.machine_var = tk.StringVar()
        self.user_var = tk.StringVar()
        self.dest_var = tk.StringVar()
        self.status_var = tk.StringVar(value="Aguardando")
        self.current_detail_var = tk.StringVar(value="0/0 arquivo(s)")
        self.overall_detail_var = tk.StringVar(value="0/0 etapa(s) concluída(s)")

        # Variáveis para busca por tipo de arquivo
        self.ext_docx = tk.BooleanVar(value=True)
        self.ext_pdf = tk.BooleanVar(value=True)
        self.ext_xlsx = tk.BooleanVar(value=True)
        self.ext_txt = tk.BooleanVar(value=False)
        self.ext_zip = tk.BooleanVar(value=False)
        self.custom_ext_var = tk.StringVar(value="")

        self.build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(100, self.process_ui_queue)

    def build_ui(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass

        # Cores corporativas modernas
        BG_COLOR = "#F5F7FA"
        self.root.configure(bg=BG_COLOR)
        
        main = ttk.Frame(self.root, padding=16)
        main.pack(fill="both", expand=True)

        # Seção de Conexão
        conn_frame = ttk.LabelFrame(main, text=" Conexão e Perfil ", padding=12)
        conn_frame.pack(fill="x", pady=(0, 10))

        ttk.Label(conn_frame, text="Nome da máquina:").grid(row=0, column=0, sticky="w", pady=4)
        self.machine_entry = ttk.Entry(conn_frame, textvariable=self.machine_var, width=35)
        self.machine_entry.grid(row=0, column=1, sticky="ew", padx=8, pady=4)

        self.btn_detect = ttk.Button(conn_frame, text="Detectar Usuário", command=self.detect_user)
        self.btn_detect.grid(row=0, column=2, padx=4, pady=4)

        self.btn_list = ttk.Button(conn_frame, text="Listar Usuários", command=self.load_users)
        self.btn_list.grid(row=0, column=3, padx=4, pady=4)

        ttk.Label(conn_frame, text="Usuário alvo:").grid(row=1, column=0, sticky="w", pady=4)
        self.user_combo = ttk.Combobox(conn_frame, textvariable=self.user_var, state="readonly", width=33)
        self.user_combo.grid(row=1, column=1, sticky="ew", padx=8, pady=4)

        ttk.Label(conn_frame, text="Destino local:").grid(row=2, column=0, sticky="w", pady=4)
        self.dest_entry = ttk.Entry(conn_frame, textvariable=self.dest_var, width=35)
        self.dest_entry.grid(row=2, column=1, sticky="ew", padx=8, pady=4)

        self.btn_browse = ttk.Button(conn_frame, text="Selecionar Pasta", command=self.select_destination)
        self.btn_browse.grid(row=2, column=2, columnspan=2, sticky="ew", padx=4, pady=4)

        conn_frame.columnconfigure(1, weight=1)

        # Seção de Filtro por Tipo de Arquivo (Novo v6.4 — acrescentado, não substitui)
        filter_frame = ttk.LabelFrame(main, text=" Cópia por Tipo de Arquivo (Opcional) ", padding=12)
        filter_frame.pack(fill="x", pady=(0, 10))

        ttk.Label(filter_frame, text="Selecione os tipos de arquivo para buscar em todo o perfil do usuário:").grid(row=0, column=0, columnspan=6, sticky="w", pady=(0, 8))

        ttk.Checkbutton(filter_frame, text=".docx", variable=self.ext_docx).grid(row=1, column=0, sticky="w", padx=6)
        ttk.Checkbutton(filter_frame, text=".pdf", variable=self.ext_pdf).grid(row=1, column=1, sticky="w", padx=6)
        ttk.Checkbutton(filter_frame, text=".xlsx", variable=self.ext_xlsx).grid(row=1, column=2, sticky="w", padx=6)
        ttk.Checkbutton(filter_frame, text=".txt", variable=self.ext_txt).grid(row=1, column=3, sticky="w", padx=6)
        ttk.Checkbutton(filter_frame, text=".zip", variable=self.ext_zip).grid(row=1, column=4, sticky="w", padx=6)

        ttk.Label(filter_frame, text="Outras extensões (ex: .jpg, .pst):").grid(row=2, column=0, columnspan=2, sticky="w", pady=(8, 0))
        self.custom_ext_entry = ttk.Entry(filter_frame, textvariable=self.custom_ext_var, width=30)
        self.custom_ext_entry.grid(row=2, column=2, columnspan=3, sticky="ew", pady=(8, 0), padx=4)

        # Seção de Ações: dois botões — Cópia Completa (original) e Cópia por Tipo (nova)
        action_frame = ttk.Frame(main, padding=4)
        action_frame.pack(fill="x", pady=(0, 10))

        self.btn_copy = ttk.Button(action_frame, text="Cópia Completa do Perfil", command=self.start_copy)
        self.btn_copy.pack(side="left", padx=(0, 8))

        self.btn_copy_filtered = ttk.Button(action_frame, text="Cópia por Tipo de Arquivo", command=self.start_copy_filtered)
        self.btn_copy_filtered.pack(side="left", padx=(0, 8))

        self.btn_cancel = ttk.Button(action_frame, text="Cancelar Cópia", command=self.cancel_copy, state="disabled")
        self.btn_cancel.pack(side="left")

        progress_frame = ttk.LabelFrame(main, text=" Andamento e Logs ", padding=12)
        progress_frame.pack(fill="both", expand=True, pady=(0, 0))

        ttk.Label(progress_frame, text="Status:").grid(row=0, column=0, sticky="w", pady=2)
        ttk.Label(progress_frame, textvariable=self.status_var, font=("Segoe UI", 9, "bold")).grid(row=0, column=1, sticky="w", pady=2)

        ttk.Label(progress_frame, text="Item atual:").grid(row=1, column=0, sticky="w", pady=2)
        self.progress_current = ttk.Progressbar(progress_frame, orient="horizontal", mode="determinate", maximum=100)
        self.progress_current.grid(row=1, column=1, sticky="ew", pady=2, padx=(0, 8))
        ttk.Label(progress_frame, textvariable=self.current_detail_var).grid(row=2, column=1, sticky="w", pady=(0, 6))

        ttk.Label(progress_frame, text="Progresso geral:").grid(row=3, column=0, sticky="w", pady=2)
        self.progress_overall = ttk.Progressbar(progress_frame, orient="horizontal", mode="determinate", maximum=100)
        self.progress_overall.grid(row=3, column=1, sticky="ew", pady=2, padx=(0, 8))
        ttk.Label(progress_frame, textvariable=self.overall_detail_var).grid(row=4, column=1, sticky="w", pady=(0, 8))

        ttk.Label(progress_frame, text="Log detalhado:").grid(row=5, column=0, sticky="w", pady=(4, 0))
        
        log_container = ttk.Frame(progress_frame)
        log_container.grid(row=6, column=0, columnspan=2, sticky="nsew", pady=(4, 0))

        self.log_text = tk.Text(log_container, wrap="word", height=14, font=("Consolas", 9))
        self.log_text.pack(side="left", fill="both", expand=True)
        scrollbar = ttk.Scrollbar(log_container, orient="vertical", command=self.log_text.yview)
        scrollbar.pack(side="right", fill="y")
        self.log_text.configure(yscrollcommand=scrollbar.set)

        progress_frame.columnconfigure(1, weight=1)
        progress_frame.rowconfigure(6, weight=1)

    def append_log(self, text: str):
        self.log_text.insert("end", text)
        self.log_text.see("end")
        self.root.update_idletasks()

    def set_controls_state(self, enabled: bool):
        state = "normal" if enabled else "disabled"
        for w in (self.machine_entry, self.user_combo, self.dest_entry, self.btn_detect, self.btn_list, self.btn_browse, self.btn_copy, self.btn_copy_filtered, self.custom_ext_entry):
            w.configure(state=state)
        self.btn_cancel.configure(state="normal" if not enabled else "disabled")

    def process_ui_queue(self):
        try:
            while True:
                payload = self.ui.queue.get_nowait()
                kind = payload[0]
                if kind == "log":
                    self.append_log(payload[1])
                elif kind == "status":
                    self.status_var.set(payload[1])
                elif kind == "current_mode":
                    mode = payload[1]
                    if mode == "indeterminate":
                        self.progress_current.configure(mode="indeterminate")
                        self.progress_current.start(12)
                    else:
                        self.progress_current.stop()
                        self.progress_current.configure(mode="determinate")
                elif kind == "current_progress":
                    self.progress_current["value"] = payload[1]
                elif kind == "overall_progress":
                    self.progress_overall["value"] = payload[1]
                elif kind == "current_detail":
                    self.current_detail_var.set(payload[1])
                elif kind == "overall_detail":
                    self.overall_detail_var.set(payload[1])
                elif kind == "done":
                    self.finish_copy(payload[1], payload[2])
        except queue.Empty:
            pass
        self.root.after(100, self.process_ui_queue)

    def select_destination(self):
        folder = filedialog.askdirectory(title="Selecione a pasta de destino")
        if folder:
            self.dest_var.set(folder)

    def load_users(self):
        machine = self.machine_var.get().strip()
        if not machine:
            messagebox.showwarning("Atenção", "Informe o nome da máquina.")
            return
        self.set_controls_state(False)
        self.append_log(f"[{now_str()}] [INFO] Consultando usuários da máquina remota...\n")

        def worker():
            try:
                users = get_remote_users(machine)
                self.root.after(0, lambda: self.user_combo.configure(values=users))
                if users:
                    self.root.after(0, lambda: self.user_var.set(users[0]))
                self.ui.log(f"[{now_str()}] [OK] {len(users)} usuário(s) encontrado(s).\n")
            except Exception as e:
                self.ui.log(f"[{now_str()}] [ERRO] {e}\n")
                self.root.after(0, lambda: messagebox.showerror("Erro", str(e)))
            finally:
                self.root.after(0, lambda: self.set_controls_state(True))

        threading.Thread(target=worker, daemon=True).start()

    def detect_user(self):
        machine = self.machine_var.get().strip()
        if not machine:
            messagebox.showwarning("Atenção", "Informe o nome da máquina.")
            return
        self.set_controls_state(False)
        self.append_log(f"[{now_str()}] [INFO] Detectando usuário logado...\n")

        def worker():
            try:
                user = detect_logged_user(machine)
                if not user:
                    raise RuntimeError("Não foi possível detectar o usuário logado.")
                self.root.after(0, lambda: self.user_var.set(user))
                self.ui.log(f"[{now_str()}] [OK] Usuário logado detectado: {user}\n")
            except Exception as e:
                self.ui.log(f"[{now_str()}] [ERRO] {e}\n")
                self.root.after(0, lambda: messagebox.showerror("Erro", str(e)))
            finally:
                self.root.after(0, lambda: self.set_controls_state(True))

        threading.Thread(target=worker, daemon=True).start()

    def start_copy(self):
        self._begin_copy(type_search=False)

    def start_copy_filtered(self):
        self._begin_copy(type_search=True)

    def _begin_copy(self, type_search: bool):
        machine = self.machine_var.get().strip()
        user = self.user_var.get().strip()
        dest = self.dest_var.get().strip()
        if not machine:
            messagebox.showwarning("Atenção", "Informe o nome da máquina.")
            return
        if not user:
            messagebox.showwarning("Atenção", "Selecione um usuário.")
            return
        if not dest:
            messagebox.showwarning("Atenção", "Selecione a pasta de destino.")
            return
        if self.is_copying:
            return

        allowed_exts = set()
        if type_search:
            if self.ext_docx.get(): allowed_exts.add(".docx")
            if self.ext_pdf.get(): allowed_exts.add(".pdf")
            if self.ext_xlsx.get(): allowed_exts.add(".xlsx")
            if self.ext_txt.get(): allowed_exts.add(".txt")
            if self.ext_zip.get(): allowed_exts.add(".zip")

            custom = self.custom_ext_var.get().strip()
            if custom:
                for part in custom.split(","):
                    p = part.strip()
                    if p:
                        if not p.startswith("."):
                            p = "." + p
                        allowed_exts.add(p.lower())

            if not allowed_exts:
                messagebox.showwarning("Atenção", "Selecione ao menos uma extensão de arquivo para a cópia por tipo.")
                return

        self.controller = CancelController()
        self.is_copying = True
        self.force_close_after_cancel = False
        self.set_controls_state(False)
        self.progress_current.stop()
        self.progress_current.configure(mode="determinate", value=0)
        self.progress_overall.configure(value=0)
        self.status_var.set("Iniciando cópia...")
        self.current_detail_var.set("Aguardando primeira etapa")
        self.overall_detail_var.set("0/0 etapa(s) concluída(s)")
        label = "cópia por tipo" if type_search else "cópia completa"
        self.append_log(f"[{now_str()}] [INFO] Solicitação de {label} iniciada.\n")

        def worker():
            try:
                job = copy_user_data(machine, user, dest, self.ui, self.controller, self.registry, type_search, allowed_exts)
                if job.cancelled:
                    message = (
                        f"Cópia cancelada pelo usuário.\n\n"
                        f"Máquina: {job.machine}\nUsuário: {job.user}\n"
                        f"Etapas concluídas: {len(job.steps)}/{job.planned_steps}\n"
                        f"Log: {job.log_path}"
                    )
                    self.ui.done("cancelled", message)
                else:
                    title = "Cópia concluída com sucesso" if job.warning_steps == 0 and job.failed_steps == 0 else "Cópia concluída com ressalvas"
                    message = (
                        f"{title}.\n\n"
                        f"Máquina: {job.machine}\nUsuário: {job.user}\n"
                        f"Etapas sem falha: {job.ok_steps}/{job.planned_steps}\n"
                        f"Etapas com aviso: {job.warning_steps}\n"
                        f"Arquivos processados: {job.processed_files}\n"
                        f"Arquivos copiados: {job.copied_files}\n"
                        f"Arquivos pulados: {job.skipped_files}\n"
                        f"Log: {job.log_path}"
                    )
                    self.ui.done("success", message)
            except Exception as e:
                self.ui.done("error", f"Falha durante a cópia:\n\n{e}")

        self.copy_thread = threading.Thread(target=worker, daemon=True)
        self.copy_thread.start()

    def finish_copy(self, status: str, message: str):
        self.is_copying = False
        self.registry.terminate_all()
        self.progress_current.stop()
        self.set_controls_state(True)

        if status == "cancelled":
            self.status_var.set("Cancelado")
            self.current_detail_var.set("Processo cancelado pelo usuário")
            if self.force_close_after_cancel:
                self.root.after(150, self.root.destroy)
                return
            messagebox.showinfo("Cancelado", message)
        elif status == "success":
            self.status_var.set("Concluído")
            self.current_detail_var.set("Processo finalizado")
            messagebox.showinfo("Concluído", message)
        else:
            self.status_var.set("Erro")
            self.current_detail_var.set("Falha na execução")
            messagebox.showerror("Erro", message)

    def cancel_copy(self):
        if not self.is_copying:
            return
        self.controller.request_cancel()
        self.status_var.set("Cancelando cópia...")
        self.current_detail_var.set("Encerrando processos ativos")
        self.append_log(f"[{now_str()}] [AVISO] Solicitação de cancelamento recebida.\n")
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

    root = tk.Tk()
    try:
        ttk.Style().theme_use("vista")
    except Exception:
        pass
    app = App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
