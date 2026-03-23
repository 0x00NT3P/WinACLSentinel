# 🛡️ WinACL Sentinel

> **Detecta ACL debiles en rutas del sistema Windows antes de que alguien más lo haga.**

---

## ¿Qué es esto?

**WinACL Sentinel** es una herramienta de seguridad ofensiva/defensiva para Windows que analiza los permisos ACL (Access Control Lists) de rutas del sistema exportadas desde procmon y detecta si usuarios no privilegiados tienen permisos de **escritura o creación** sobre archivos y directorios críticos.

Esto es especialmente útil para identificar vectores de **symlinks abuse**, **DLL Hijacking**, **Binary Planting** y otras técnicas de escalación de privilegios basadas en permisos mal configurados.

---

## ⚡ ¿Cómo funciona?

El flujo es simple pero poderoso:

```
CSV con rutas capturadas  →  Análisis ACL  →  Directorios o archivos con ACL debiles
     (Process Monitor)           🔍                           🚨
```

1. Capturás las rutas que accede un proceso SYSTEM con **Process Monitor** (Sysinternals)
2. Exportás el log como CSV
3. WinACL Sentinel analiza cada ruta y verifica si tienes permisos de escritura, modificacion o si eres el owner.
4. Sube por el árbol de directorios buscando dónde puedes escribir, crear archivos, carpetas o modificar.

---

## 🚀 Instalación

### Requisitos

- Python 3.8+
- Windows (obligatorio — usa APIs Win32)

### Setup

```bash
# Clonar el repositorio
git clone https://github.com/tu-usuario/winacl-sentinel.git
cd winacl-sentinel

# Instalar dependencias
pip install -r requirements.txt
```

---

## 🎯 Uso

### Preparar el CSV con Process Monitor

1. Abrir **Process Monitor** (procmon.exe) como administrador
2. Filtrá por el proceso que quieres analizar y eventos: **File System**
3. Exportar el log: `File → Save → CSV`

El CSV debe contener al menos las columnas: `Path`, `Operation`, `Event Class`

### Ejecutar el análisis

```bash
python main.py --csv "C:\ruta\al\log.csv"
```

### Ejemplo de salida

```
ESCRITURA detectado en C:\Windows\System32\CatRoot para: {'NT SERVICE\\CryptSvc'}

CREACIÓN   detectado en  C:\AppXYZ\modules\              para:  {'BUILTIN\Users'}

[AVISO] El archivo no existe: C:\AppXYZ\missing.dll
  └── ESCRITURA y CREACIÓN detectado en: C:\AppXYZ  para: {'DESKTOP-ABC\Usuario'}
```

---

## 🔍 ¿Qué detecta exactamente?

| Tipo | Descripción                              | Riesgo |
|------|------------------------------------------|--------|
| **ESCRITURA** | Puedes sobrescribir el archivo existente | 🔴 Crítico |
| **CREACIÓN** | Puedes crear archivos en el directorio   | 🟠 Alto |
| **ESCRITURA y CREACIÓN** | Ambos permisos presentes                 | 🔴 Crítico |
| **Owner** | Eres el propietario del archivo          | 🟡 Revisar |

### SIDs privilegiados ignorados (falsos positivos)

La herramienta ignora automáticamente permisos de:
- `S-1-5-18` — SYSTEM
- `S-1-5-32-544` — Administrators
- `S-1-5-80-956...` — TrustedInstaller

---

## 🧩 Casos de uso

### 🏴 Red Team / Pentesting / Bug Bounty
Identificar rutas donde puedes plantar DLLs, enlaces simbolicos o junction de directorios para escalar privilegios durante una evaluación.

### 🛡️ Blue Team / Hardening
Auditar permisos de aplicaciones instaladas y detectar configuraciones inseguras antes de que sean explotadas.

### 🔬 Malware Analysis
Entender qué rutas intenta tocar un binario sospechoso y si esas rutas son explotables.

---

## 📁 Estructura del proyecto

```
winacl-sentinel/
├── main.py          # Punto de entrada principal
├── banner.py        # Banner
├── README.md        # Este archivo
└── examples/
    └── claude-svc.csv   # CSV de ejemplo para pruebas
```

---

## ⚠️ Advertencias

> **Esta herramienta está diseñada para uso en entornos donde tienes autorización explícita.**
> Usarla contra sistemas sin permiso puede ser ilegal dependiendo de tu jurisdicción.

- Requiere ejecutarse con el usuario que quieres analizar (no necesita admin)
- Los resultados dependen del contexto del usuario actual
- Algunos paths del sistema pueden generar errores de acceso — esto es esperado

---

## 🤝 Contribuciones

¿Encontraste un bug? ¿Tienes una mejora? Las PRs son bienvenidas.

1. Fork del repo
2. Creá tu branch: `git checkout -b feature/nueva-feature`
3. Commit: `git commit -m 'Agrega nueva feature'`
4. Push: `git push origin feature/nueva-feature`
5. Abrí un Pull Request

---

## 📄 Licencia

MIT License — haz lo que quieras, pero con responsabilidad.

---

<div align="center">

*"Cuando nada es real, todo es POSIBLE."*

</div>