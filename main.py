import ntsecuritycon as con
import win32api
import win32security
import os
import csv

def get_current_user_sid():
    try:
        # 1. Obtener el nombre del usuario actual
        user_name = win32api.GetUserName()

        # 2. Buscar el SID asociado a ese nombre
        # LookupAccountSid devuelve (nombre, dominio, tipo_de_sid)
        # Pero LookupAccountName devuelve (sid, dominio, tipo_de_sid)
        sid, domain, sid_type = win32security.LookupAccountName(None, user_name)

        return sid, domain, user_name
    except Exception as e:
        return f"Error: {e}", None

def get_file_owner(filename):
    # Get the file's security descriptor, specifically the OWNER_SECURITY_INFORMATION
    security_descriptor = win32security.GetFileSecurity(
        filename,
        win32security.OWNER_SECURITY_INFORMATION
    )

    # Get the owner's Security Identifier (SID) from the security descriptor
    owner_sid = security_descriptor.GetSecurityDescriptorOwner()

    return owner_sid

def get_name_by_sid(sid):
    name, domain, sid_type = win32security.LookupAccountSid(None, sid)
    return f"{domain}\\{name}"

def get_acl(path, privileged_sids_strings, current_user_sid, current_user_name):
    acl_by_users = set()
    acl_by_dir = set()
    # 4. Verificamos si tiene permisos de ESCRITURA real
    # Usamos una máscara que cubra: Escribir Datos, Append, o Full Control
    # sino existe:  verificar si las carpetas del arbol de directorio existen, si tengo permisos de escritura, modificacion o si soy el owner
    write_mask = con.FILE_WRITE_DATA | con.FILE_APPEND_DATA | con.GENERIC_WRITE
    create_folder_mask = con.FILE_APPEND_DATA

    sd = win32security.GetFileSecurity(path, win32security.DACL_SECURITY_INFORMATION)
    dacl = sd.GetSecurityDescriptorDacl()
    if not dacl: return False

    # si existe:    verificar si el usuario actual es el owner si lo es agregarlo a acl_by_users
    # print(f" owner: {get_file_owner(path)}")
    if current_user_sid == get_file_owner(path):
        acl_by_users.add(f"Owner: {current_user_name}")
        return acl_by_users, acl_by_dir if acl_by_users else False

    for i in range(dacl.GetAceCount()):
        ace = dacl.GetAce(i)
        # Estructura correcta para desempaquetar la ACE en pywin32
        header, mask, sid = ace[0], ace[1], ace[2]
        account = get_name_by_sid(sid)

        # 1. Solo nos importan los "ALLOW"
        if header[0] != con.ACCESS_ALLOWED_ACE_TYPE:
            continue

        # 2. Convertimos el SID de la ACE a STRING para una comparación INFALIBLE
        sid_str = win32security.ConvertSidToStringSid(sid)

        # 3. ¿Es un SID privilegiado?
        if sid_str in privileged_sids_strings:
            continue

        if (mask & write_mask) or (mask == con.FILE_ALL_ACCESS):
            # print(f" mask: {mask} Mask Hex: {hex(mask)} mask_all:{WRITE_MASK} mask_all_hex:{hex(WRITE_MASK)}")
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
        # TODO: verificar si el archivo existe
        vulnerable_users = set()
        if os.path.exists(path):
            vulnerable_users, acl_by_dir = get_acl(path, privileged_sids_strings, current_user_sid, current_user_name)

        else:
            print(f"[AVISO] El archivo no existe: {path}")

            current_path = os.path.dirname(path)
            if os.path.exists(current_path):
                while True:
                    # Comprobar si la carpeta existe y se puede escribir
                    #current_path_acl = get_acl(current_path, privileged_sids_strings, current_user_sid, current_user_name)
                    #print(f"[AVISO] Permiso de escritura OK en: {current_path} para: {current_path_acl}") if current_path_acl else False

                    current_path_acl, acl_by_dir = get_acl(current_path, privileged_sids_strings, current_user_sid, current_user_name)

                    if current_path_acl or acl_by_dir:
                        tipo = "ESCRITURA y CREACIÓN" if (current_path_acl and acl_by_dir) else ("ESCRITURA" if current_path_acl else "CREACIÓN")
                        usuarios = current_path_acl or acl_by_dir
                        print(f"[!] {tipo} detectado en: {current_path} para: {usuarios}")

                    parent_dir = os.path.dirname(current_path)

                    if parent_dir == current_path or is_drive_letter(parent_dir):
                        break
                    current_path = parent_dir

            else:
                print(f"[ERROR] La carpeta no existe: {current_path}")

        return list(vulnerable_users) if vulnerable_users else False
    except Exception:
        return False

# Abre el archivo PML
# Creamos un conjunto para rastrear lo que ya vimos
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

with open('D:\\work-reversing\\ProcessMonitor\\output.csv', mode='r', newline='', encoding='utf-8') as file: #
    #csv_reader = csv.reader(file)
    csv_reader = csv.DictReader(file)
    current_user_sid,domain, current_user_name = get_current_user_sid()
    #print(f" current_user: {current_user_sid}")
    for row in csv_reader:
        path = row['Path']
        operation = row['Operation']
        eventClass = row['Event Class']

        filename = os.path.basename(path)
        # TODO: verificar no solo al inicio sino en todo el nombre del archivo
        if filename.startswith('$'):
            continue

        # Filtramos que tenga path y que no sea algo que ya procesamos
        if path and path not in paths_vistos and eventClass == "File System":
            # Agregamos al set para que la próxima vez sea ignorado
            # print(event.path)
            paths_vistos.add(path)

            #print(f"Usuario: {path} Operation: {operation} EventClass: {eventClass}")
            users_valid = is_vulnerable_path(path, privileged_sids, current_user_sid, current_user_name)
            if users_valid:
                print(operation, path, users_valid)