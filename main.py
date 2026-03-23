import ntsecuritycon as con
import win32api
import win32security
import click, os
import csv as csv_read

from rich.tree import Tree
from rich import print as rprint
from colorama import init, Fore, Style

from banner import print_banner

init(autoreset=True)

def get_current_user_sid():
    try:
        user_name = win32api.GetUserName()
        sid, domain, sid_type = win32security.LookupAccountName(None, user_name)
        return sid, domain, user_name
    except Exception as e:
        return f"Error: {e}", None

def get_file_owner(filename):
    security_descriptor = win32security.GetFileSecurity(
        filename,
        win32security.OWNER_SECURITY_INFORMATION
    )

    owner_sid = security_descriptor.GetSecurityDescriptorOwner()

    return owner_sid

def get_name_by_sid(sid):
    name, domain, sid_type = win32security.LookupAccountSid(None, sid)
    return f"{domain}\\{name}"

def get_acl(path, privileged_sids_strings, current_user_sid, current_user_name):
    acl_by_users = set()
    acl_by_dir = set()

    write_mask = con.FILE_WRITE_DATA | con.FILE_APPEND_DATA | con.GENERIC_WRITE
    create_folder_mask = con.FILE_APPEND_DATA

    sd = win32security.GetFileSecurity(path, win32security.DACL_SECURITY_INFORMATION)
    dacl = sd.GetSecurityDescriptorDacl()
    if not dacl: return False

    if current_user_sid == get_file_owner(path):
        acl_by_users.add(f"Owner: {current_user_name}")
        return acl_by_users, acl_by_dir if acl_by_users else False

    for i in range(dacl.GetAceCount()):
        ace = dacl.GetAce(i)
        header, mask, sid = ace[0], ace[1], ace[2]
        account = get_name_by_sid(sid)

        # 1. Solo nos importan los "ALLOW"
        if header[0] != con.ACCESS_ALLOWED_ACE_TYPE:
            continue

        sid_str = win32security.ConvertSidToStringSid(sid)

        if sid_str in privileged_sids_strings:
            continue

        if (mask & write_mask) or (mask == con.FILE_ALL_ACCESS):
            acl_by_users.add(account)

        if os.path.isdir(path):
            if mask & create_folder_mask:
                acl_by_dir.add(account)

    return  acl_by_users, acl_by_dir

def is_drive_letter(path):
    drive, rest = os.path.splitdrive(path.rstrip('\\/'))
    return bool(drive) and not bool(rest)

def is_vulnerable_path(path, privileged_sids_strings, current_user_sid, current_user_name):
    try:
        tree = Tree("",guide_style="bold magenta")
        vulnerable_users = set()
        if os.path.exists(path):
            vulnerable_users, acl_by_dir = get_acl(path, privileged_sids_strings, current_user_sid, current_user_name)

        tree.label = f"[bold magenta]\n[AVISO] [white]El archivo no existe: [red]{path.strip()}" if not os.path.exists(path) else f"[bold magenta]\n{path.strip()}"
        #if not os.path.exists(path):
            #tree.label = f"[bold magenta]\n[AVISO] [white]El archivo no existe: [red]{path.strip()}"

        current_path = os.path.dirname(path)
        if os.path.exists(current_path):
            while True:
                current_path_acl, acl_by_dir = get_acl(current_path, privileged_sids_strings, current_user_sid, current_user_name)

                if current_path_acl or acl_by_dir:
                    tipo = "ESCRITURA y CREACIÓN" if (current_path_acl and acl_by_dir) else ("ESCRITURA" if current_path_acl else "CREACIÓN")
                    usuarios = current_path_acl or acl_by_dir
                    #print(f"[!] {tipo} detectado en: {current_path} para: {usuarios}")
                    tree.add(f"[yellow] {tipo} [white] detectado en:[red] {current_path} [white]para: [green]{usuarios}")

                parent_dir = os.path.dirname(current_path)

                if parent_dir == current_path or is_drive_letter(parent_dir):
                    break
                current_path = parent_dir

        else:
            print(f"\n[ERROR] La carpeta no existe: {current_path}")

        return vulnerable_users, tree
        #return (vulnerable_users, tree) if vulnerable_users else (None, None)
    except Exception:
        return None, None

paths_vistos = set()

privileged_sids = [
    "S-1-5-18",                                  # Local System
    "S-1-5-32-544",                              # Administrators
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" # TrustedInstaller
]

# Archivos para test unitarios
#path = "C:\\ProgramData\\McAfee\\WebAdvisor\\TaskManager.dll\\log_002F005A00210015000D.txt"
#path = "C:\\appverifUI.dll"
#path = "C:\\Windows\\System32\\ActionCenter.dll"
#path = "C:\Users\Nisae\AppData\Local\Intel\SUR\QUEENCREEK\intermediate_data\u-000000.db" archivo en el cual no tengo permisos pero soy el creado
#path = "C:\Users\Nisae\AppData\Local\Intel\SUR\QUEENCREEK\intermediate_data\test" archivo que no existe pero tengo permisos de escritura en la carpeta
#path = "C:\\Windows\\System32\\1poc.txt" el archivo no existe y no puedo escribir en ninguna carpeta de la ruta

@click.group()
def check():
    pass

@check.command()
@click.option('--csv', required=True, help="csv file path")
@click.pass_context
def check(ctx, csv):
    with open(csv, mode='r', newline='', encoding='utf-8') as file: #
        csv_reader = csv_read.DictReader(file)
        current_user_sid,domain, current_user_name = get_current_user_sid()
        for row in csv_reader:
            path = row['Path']
            operation = row['Operation']
            eventClass = row['Event Class']

            filename = os.path.basename(path)
            # TODO: verificar no solo al inicio sino en todo el nombre del archivo
            if filename.startswith('$'):
                continue

            if path and path not in paths_vistos and eventClass == "File System":
                paths_vistos.add(path)

                users_valid, tree = is_vulnerable_path(path, privileged_sids, current_user_sid, current_user_name)
                if users_valid:
                    #print(operation, path, users_valid)
                    print(f"{Fore.YELLOW}ESCRITURA {Fore.WHITE}detectado en {Fore.RED}{path.strip()} {Fore.WHITE}para: {Fore.GREEN}{users_valid}{Style.RESET_ALL}")

                if tree and tree.children:
                    rprint(tree)
                    print()




if __name__ == '__main__':
    print_banner()
    check()