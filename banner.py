from colorama import init, Fore, Style

init(autoreset=True)

BANNER = f"""
{Fore.MAGENTA}██╗    ██╗██╗███╗   ██╗ █████╗  ██████╗██╗      {Fore.RED}███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗     
{Fore.MAGENTA}██║    ██║██║████╗  ██║██╔══██╗██╔════╝██║      {Fore.RED}██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║     
{Fore.MAGENTA}██║ █╗ ██║██║██╔██╗ ██║███████║██║     ██║      {Fore.RED}███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║     
{Fore.MAGENTA}██║███╗██║██║██║╚██╗██║██╔══██║██║     ██║      {Fore.RED}╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║     
{Fore.MAGENTA}╚███╔███╔╝██║██║ ╚████║██║  ██║╚██████╗███████╗ {Fore.RED}███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗
{Fore.MAGENTA} ╚══╝╚══╝ ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝ ╚═════╝╚══════╝ {Fore.RED}╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝
{Style.RESET_ALL}"""

INFO = (
    f"  {Fore.YELLOW}[ ACL Vulnerability Check for Windows ]{Style.RESET_ALL}\n"
    f"  {Fore.WHITE}Detecta permisos de escritura indebidos en rutas del sistema{Style.RESET_ALL}\n"
    f"  {'─' * 70}\n"
    f"  {Fore.GREEN}v1.0.0{Style.RESET_ALL}  "
    f"{Fore.CYAN}by Victor Rodriguez aka @NT3P{Style.RESET_ALL}\n"
    f"          "
    f"{Fore.WHITE}uso: {Fore.CYAN}python main.py check --csv <archivo.csv>{Style.RESET_ALL}\n"
    f"  {Fore.WHITE}{'─' * 70}{Style.RESET_ALL}"
)

def print_banner():
    print(BANNER)
    print(INFO)
    print()