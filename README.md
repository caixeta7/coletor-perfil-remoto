# Coletor de Perfil Remoto

Ferramenta com interface gráfica (Python/Tkinter) que copia o perfil de um usuário de outra máquina Windows pela rede, usando o compartilhamento administrativo `\\MAQUINA\C$` e o Robocopy. Serve para backup ou migração de perfil antes de formatar ou trocar a máquina.

## Funcionalidades

- **Listar usuários** da máquina remota (pastas em `C:\Users`, ignorando perfis de sistema como `Default`, `Public` e `Administrador`).
- **Detectar o usuário logado (v6.5):** verifica pelo `C$` qual perfil está com o `NTUSER.DAT` em uso; se não for conclusivo, consulta `quser` e WMI/CIM (DCOM e depois WinRM).
- **Modo "Perfil completo":** copia `Desktop`, `Documents`, `Downloads`, `Pictures`, `Videos` e `Music` com Robocopy multithread (`/MT:16`), e as pastas `OneDrive*` arquivo por arquivo (mais tolerante a arquivos sob demanda).
- **Arquivos de Programas RFB (v6.5):** na cópia completa, inclui `C:\Arquivos de Programas RFB` da máquina remota (opção ligada por padrão).
- **Modo "Por tipo de arquivo":** procura em todo o perfil só as extensões escolhidas (`.docx`, `.pdf`, `.xlsx`, `.txt`, `.zip` ou outras digitadas).
- Execução em segundo plano com barra de progresso, botão **Cancelar** (encerra os processos do Robocopy) e resumo final por etapa.
- Classificação de falhas: arquivo em uso (código 32), erro de rede e demais erros, com log detalhado.

## Tecnologias

- Python 3.10+ (biblioteca padrão apenas: `tkinter`, `subprocess`, `ctypes`, `threading`)
- Robocopy, `quser` e PowerShell/CIM (nativos do Windows)
- PyInstaller (opcional, para gerar o `.exe`)

## Estrutura

| Arquivo | Descrição |
|---|---|
| `coletor_perfil_remoto_v6_5.py` | Versão atual |
| `coletor_perfil_remoto_v6_4.py`, `coletor_perfil_remoto_v6_3.py` | Versões anteriores, mantidas para referência |
| `test_coletor.py` | Checagens das funções de parsing, mapeamento de perfil e cópia via `\\localhost\C$` |

## Pré-requisitos

- Windows com Python 3.10 ou superior.
- Conta com permissão de administrador na máquina remota (acesso a `\\MAQUINA\C$`).
- Porta 445 (SMB) liberada até a máquina remota. A detecção por CIM usa DCOM/RPC ou WinRM.

## Como executar

```powershell
python coletor_perfil_remoto_v6_5.py
```

1. Informe o nome ou IP da máquina remota.
2. Clique em **Detectar logado** ou **Listar usuários** e escolha o perfil.
3. Escolha a pasta de destino e o modo (**Perfil completo** ou **Por tipo de arquivo**).
4. Clique em **Iniciar cópia**.

A cópia vai para `<destino>\<MAQUINA>_<usuario>\`, com uma subpasta por etapa. O log fica em `<destino>\<MAQUINA>_<usuario>\_logs\log_copia_AAAAMMDD_HHMMSS.txt`.

## Testes

```powershell
python test_coletor.py
```

Precisa de acesso a `\\localhost\C$` (rodar como administrador). Sai com `ok - todas as checagens passaram` quando tudo está certo.

## Gerar o executável (opcional)

```powershell
pip install pyinstaller
pyinstaller --onefile --windowed --icon pc.ico --add-data "pc.ico;." coletor_perfil_remoto_v6_5.py
```

O ícone `pc.ico` e os arquivos `.spec` não são versionados (`.gitignore`); sem o ícone, remova as opções `--icon` e `--add-data`.

## Observações

- A cópia usa `/COPY:DAT` (dados, atributos e datas). **Permissões NTFS (ACLs) não são copiadas.**
- Arquivos abertos na máquina remota (por exemplo, `.pst` do Outlook) falham com código 32 e aparecem no resumo; feche o programa e repita a cópia.
- Nenhuma variável de ambiente é necessária.

## Melhorias futuras

- Mover as versões antigas para uma pasta `versoes/` ou para tags do Git.
- Opção para copiar também as ACLs (`/COPY:DATS`) quando o destino estiver no mesmo domínio.
