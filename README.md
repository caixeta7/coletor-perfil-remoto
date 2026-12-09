# Coletor de Perfil Remoto (Robocopy Automation)

Utilitário avançado em Python (com interface gráfica Tkinter) para backup e migração segura de perfis de usuários Windows via rede (SMB/Robocopy).

## 🚀 Funcionalidades
- **Interface Gráfica Intuitiva:** Seleção de origem, destino e opções de exclusão.
- **Execução Assíncrona:** Não trava a interface durante a cópia pesada de arquivos.
- **Tratamento de ACLs e Arquivos em Uso:** Utiliza Robocopy com parâmetros otimizados para preservar permissões e lidar com arquivos abertos.
- **Detectar usuário logado (v6.5):** verifica pelo compartilhamento `C$` qual perfil está com o `NTUSER.DAT` em uso; se não for conclusivo, consulta `quser` e WMI/CIM (DCOM, depois WinRM).
- **Arquivos de Programas RFB (v6.5):** na cópia completa, inclui `C:\Arquivos de Programas RFB` da máquina remota (opção ligada por padrão).

## ✅ Checagem
`python test_coletor.py` (precisa de acesso ao `\\localhost\C$`).

## 🛠️ Tecnologias
- Python 3.12, Tkinter, Subprocess (Robocopy)

## ⚙️ Uso
Execute o script `.py` ou o executável compilado para iniciar a migração de perfil.
