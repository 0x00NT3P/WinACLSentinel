from procmon_parser import ProcmonLogsReader
import win32security
import ntsecuritycon as con

import win32api
import win32security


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

    # Use LookupAccountSid to translate the SID to a name and domain
    name, domain, account_type = win32security.LookupAccountSid(None, owner_sid)

    return owner_sid

def is_vulnerable_path(path, privileged_sids_strings):
    try:
        sd = win32security.GetFileSecurity(path, win32security.DACL_SECURITY_INFORMATION)
        dacl = sd.GetSecurityDescriptorDacl()
        if not dacl: return False

        vulnerable_users = set()

        # verificar si el usuario actual es el owner si lo es agregarlo a vulnerable_users

        for i in range(dacl.GetAceCount()):
            ace = dacl.GetAce(i)
            # Estructura correcta para desempaquetar la ACE en pywin32
            header, mask, sid = ace[0], ace[1], ace[2]

            # 1. Solo nos importan los "ALLOW"
            if header[0] != con.ACCESS_ALLOWED_ACE_TYPE:
                continue

            # 2. Convertimos el SID de la ACE a STRING para una comparación INFALIBLE
            sid_str = win32security.ConvertSidToStringSid(sid)

            # 3. ¿Es un SID privilegiado?
            if sid_str in privileged_sids_strings:
                continue

            # 4. Verificamos si tiene permisos de ESCRITURA real
            # Usamos una máscara que cubra: Escribir Datos, Append, o Full Control
            write_mask = con.FILE_WRITE_DATA | con.FILE_APPEND_DATA | con.GENERIC_WRITE

            if (mask & write_mask) or (mask == con.FILE_ALL_ACCESS):
                #print(f" mask: {mask} Mask Hex: {hex(mask)} mask_all:{WRITE_MASK} mask_all_hex:{hex(WRITE_MASK)}")

                name, domain, sid_type = win32security.LookupAccountSid(None, sid)
                account = f"{domain}\\{name}"
                vulnerable_users.add(account)


        return list(vulnerable_users) if vulnerable_users else False
    except Exception:
        return False

# Abre el archivo PML
# Creamos un conjunto para rastrear lo que ya vimos
paths_vistos = set()
#privileged_sids = get_privileged_sids()

privileged_sids = [
    "S-1-5-18",                                  # Local System
    "S-1-5-32-544",                              # Administrators
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" # TrustedInstaller
]

# Archivos para test unitarios
#path = "C:\\ProgramData\\McAfee\\WebAdvisor\\TaskManager.dll\\log_002F005A00210015000D.txt"
#path = "C:\\appverifUI.dll"
#path = "C:\\Windows\\System32\\ActionCenter.dll"


with open("D:\\work-reversing\\ProcessMonitor\\sync.PML", "rb") as f:
    reader = ProcmonLogsReader(f)
    sid, dom, user_name = get_current_user_sid()

    print(f"Usuario: {sid}")
    for event in reader:
        print(event)
        # Filtramos que tenga path y que no sea algo que ya procesamos
        if event.path and event.path not in paths_vistos:
            # Agregamos al set para que la próxima vez sea ignorado
            #print(event.path)
            paths_vistos.add(event.path)

            # TODO: filtrar por operaciones
            #owner_name = get_file_owner(event.path)
            #print(f"Owner: {owner_name}")
            users_valid = is_vulnerable_path(event.path, privileged_sids)
            if users_valid:
                print(event.operation, event.path, users_valid)
