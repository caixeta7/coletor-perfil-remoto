"""Checagem rápida da lógica do coletor. Rode: python test_coletor.py"""
import os
import getpass
import tempfile
import threading
import unittest.mock as mock

import coletor_perfil_remoto_v6_5 as c

# quser: primeira linha é cabeçalho; sessão ativa vem antes da desconectada.
out = (" USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\n"
       " maria                                     2  Disc        3:10  01/12/2026 08:00\n"
       ">joao.silva            console             1  Ativo     nenhum   01/12/2026 10:01\n")
assert c.parse_quser_output(out) == ["joao.silva", "maria"], c.parse_quser_output(out)
assert c.parse_quser_output("") == []

# Conta do domínio -> pasta do perfil.
profiles = ["Joao.Silva", "maria.EMPRESA", "carlos", "carlos.000"]
assert c.match_profile_folder(r"EMPRESA\JOAO.SILVA", profiles) == "Joao.Silva"
assert c.match_profile_folder(r"EMPRESA\maria", profiles) == "maria.EMPRESA"
assert c.match_profile_folder("carlos@empresa.local", profiles) == "carlos"
assert c.match_profile_folder(r"EMPRESA\ninguem", profiles) is None

# Nome da máquina é validado antes de virar caminho UNC / script PowerShell.
assert c.normalize_machine_name(r"  \\PC-01 ") == "PC-01"
for bad in ("", "pc'; calc", r"pc\c$", "pc 01"):
    try:
        c.normalize_machine_name(bad)
        raise AssertionError(f"aceitou {bad!r}")
    except ValueError:
        pass

# Erros do robocopy em pt-BR (cp850) e em inglês.
pt = "2026/12/01 18:30:35 ERRO 32 (0x00000020) Copiando Diretório C:\\x\\Pasta\\"
assert c.parse_robocopy_issue(pt, "s").code == "32"
en = "2026/12/01 18:30:35 ERROR 5 (0x00000005) Copying File C:\\x\\a.txt"
assert c.parse_robocopy_issue(en, "s").path == "C:\\x\\a.txt"
assert c.oem_encoding().startswith("cp")

# Pasta RFB entra na cópia completa quando existe e vira aviso quando não existe.
me = getpass.getuser()
with tempfile.TemporaryDirectory() as dest:
    real_isdir = os.path.isdir
    rfb = rf"\\localhost\C$\{c.RFB_FOLDER}"
    with mock.patch.object(c.os.path, "isdir", lambda p: True if p == rfb else real_isdir(p)):
        _, _, plan, notes = c.build_copy_plan("localhost", me, dest)
    assert plan[-1].label == c.RFB_FOLDER and plan[-1].source == rfb and not notes
    with mock.patch.object(c.os.path, "isdir", lambda p: False if p == rfb else real_isdir(p)):
        _, _, plan, notes = c.build_copy_plan("localhost", me, dest)
    assert all(i.label != c.RFB_FOLDER for i in plan) and notes
    _, _, plan, _ = c.build_copy_plan("localhost", me, dest, include_rfb=False)
    assert all(i.label != c.RFB_FOLDER for i in plan)

# Detecção real contra esta máquina: o NTUSER.DAT de quem está logado fica bloqueado.
user, how, found = c.detect_logged_user("localhost")
assert user.lower() == me.lower(), (user, how)
assert c.match_profile_folder(r"X\%s" % me.upper(), found) == user

# Cópia real com robocopy (pasta e arquivo único) e cancelamento.
ui, reg = c.UiBridge(), c.ProcessRegistry()
with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst:
    os.makedirs(os.path.join(src, "sub ção"))
    for name in ("a.txt", os.path.join("sub ção", "b.pdf")):
        with open(os.path.join(src, name), "w") as f:
            f.write("x")
    step = c.run_fast_directory_copy(c.PlanItem("T", src, dst, "fast_dir"), c.Logger(ui), ui, c.CancelController(), reg)
    assert step.success and os.path.exists(os.path.join(dst, "sub ção", "b.pdf"))

    ok, issue, _ = c.run_copy_one_file(os.path.join(src, "a.txt"), src, os.path.join(dst, "one"), "T", c.CancelController(), reg)
    assert ok and issue is None and os.path.exists(os.path.join(dst, "one", "a.txt"))

    cancelled = c.CancelController()
    cancelled.request_cancel()
    try:
        c.run_copy_one_file(os.path.join(src, "a.txt"), src, dst, "T", cancelled, reg)
        raise AssertionError("não cancelou")
    except c.UserCancelledCopy:
        pass
    assert not reg.processes

# A interface recebe chamadas de outras threads pela fila (Tk não é thread-safe).
hit = []
t = threading.Thread(target=lambda: ui.call(lambda: hit.append(1)))
t.start(); t.join()
while not ui.queue.empty():
    item = ui.queue.get()
    if item[0] == "call":
        item[1]()
assert hit == [1]

# PNG do ícone: codificar e decodificar de volta devolve os mesmos pixels; o pc.ico real decodifica.
px = bytes(range(256)) * 4  # 16x16 RGBA
w, h, rows = c._decode_rgba_png(c._encode_rgba_png(16, px))
assert (w, h) == (16, 16) and b"".join(rows) == px
with open(c.resource_path("pc.ico"), "rb") as f:
    assert c._decode_rgba_png(f.read())[:2] == (512, 512)

print("ok - todas as checagens passaram")
