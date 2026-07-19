# Honeypot Cowrie con IA

Prototipo para el análisis automatizado de registros de seguridad generados por un honeypot SSH de baja interacción (**Cowrie**), mediante un modelo de lenguaje de gran escala (**GPT-5.6 Terra**, vía API de OpenAI).

Desarrollado como parte del Trabajo Final del **Diplomado en Ciberseguridad — Universidad Mayor de San Simón**, Facultad de Ciencias y Tecnología.

---

## 📋 Qué hace este prototipo

1. **Captura** intentos de intrusión SSH mediante Cowrie, simulando un servidor Linux vulnerable.
2. **Extrae y filtra** los eventos relevantes del log crudo (`cowrie.json`).
3. **Correlaciona** sesiones dispersas de una misma IP en incidentes coherentes (una sola ejecución de una herramienta de fuerza bruta puede generar decenas de sesiones distintas en Cowrie; el prototipo las agrupa en un único incidente por ataque).
4. **Analiza** cada incidente con un modelo de lenguaje (GPT-5.6 Terra), generando un informe estructurado con resumen, severidad, técnicas MITRE ATT&CK, indicadores de compromiso y recomendaciones.
5. **Se defiende** contra intentos de inyección de instrucciones (*prompt injection*) presentes en los propios datos del atacante.

---

## 🏗️ Arquitectura

```
Honeypot Cowrie (VM Ubuntu)
        │  genera
        ▼
cowrie.json (JSON Lines, log crudo)
        │  Etapa 1: lectura y filtrado de eventos relevantes
        ▼
Sesiones estructuradas (por session_id de Cowrie)
        │  Etapa 2: correlación por IP + ventana temporal (10 min)
        ▼
Incidentes correlacionados
        │  Etapa 3: construcción del prompt (system + user)
        ▼
API OpenAI — modelo gpt-5.6-terra
  (system: rol + regla de seguridad anti-inyección + técnicas MITRE permitidas
   user: datos del incidente, tratados explícitamente como datos, no instrucciones)
        │  Salida validada contra JSON Schema estricto
        ▼
Informe estructurado en Markdown
```

---

## 🧰 Herramientas utilizadas

| Herramienta | Uso |
|---|---|
| [Cowrie](https://github.com/cowrie/cowrie) | Honeypot SSH/Telnet de baja interacción |
| [VMware Workstation](https://www.vmware.com/products/workstation-pro.html) | Virtualización del entorno de laboratorio |
| Ubuntu Server | Sistema operativo de la VM honeypot |
| Kali Linux | Sistema operativo de la VM atacante |
| [Nmap](https://nmap.org/) | Escaneo de reconocimiento (Escenario E1) |
| [Hydra (THC-Hydra)](https://github.com/vanhauser-thc/thc-hydra) | Ataques de fuerza bruta SSH (Escenarios E2/E3) |
| `sshpass` | Automatización de sesiones SSH no interactivas (Escenarios E4-E7) |
| Python 3 | Lenguaje del script de análisis |
| [OpenAI API](https://platform.openai.com/) (modelo `gpt-5.6-terra`) | Análisis e interpretación de los incidentes |
| Bash | Scripts de automatización (menús interactivos) |

---

## 📁 Contenido del repositorio

```
.
├── analizar_honeypot.py    # Script principal: extracción, correlación y análisis con IA
├── menu_defensor.sh        # Menú de operación para la VM del honeypot (Ubuntu)
├── menu_atacante.sh        # Menú de operación para la VM atacante (Kali)
└── README.md                # Este archivo
```

---

## 🖥️ Requisitos previos

- 2 máquinas virtuales en red interna (recomendado: VMware Workstation, aunque también funciona con VirtualBox):
  - **VM Honeypot**: Ubuntu Server (probado en 22.04+)
  - **VM Atacante**: Kali Linux
- Ambas VMs en la misma red interna, con IPs estáticas. En este proyecto se usó:
  - Honeypot: `192.168.10.10`
  - Atacante: `192.168.10.20`
- Cuenta en [OpenAI Platform](https://platform.openai.com/) con acceso a la API y una API key generada.

---

## 🚀 Instalación paso a paso

### 1. Configurar la red interna

**En la VM Honeypot (Ubuntu):**
```bash
sudo ip addr add 192.168.10.10/24 dev <interfaz>
sudo ip link set <interfaz> up
```

**En la VM Atacante (Kali):**
```bash
sudo ip addr add 192.168.10.20/24 dev <interfaz>
sudo ip link set <interfaz> up
```

Confirmá conectividad:
```bash
ping -c 4 192.168.10.10   # desde Kali
```

> Reemplazá `<interfaz>` por el nombre real de tu adaptador de red (`ip a` para verlo — comúnmente `ens33`, `eth0`, etc.).

---

### 2. Instalar Cowrie (VM Honeypot)

```bash
# Actualizar el sistema
sudo apt update && sudo apt upgrade -y

# Instalar dependencias
sudo apt install git python3-venv libssl-dev libffi-dev build-essential -y

# Crear un usuario dedicado para correr el honeypot (buena práctica de seguridad)
sudo adduser --disabled-password --gecos "" cowrie

# Cambiar al usuario cowrie
sudo su - cowrie
```

Ya como usuario `cowrie`:
```bash
git clone https://github.com/cowrie/cowrie.git
cd cowrie
python3 -m venv cowrie-env
source cowrie-env/bin/activate
pip install --upgrade pip
pip install -e .
```

**Configurar las credenciales que el honeypot va a aceptar** (paso importante — sin esto, Cowrie puede aceptar cualquier credencial por defecto):
```bash
cp etc/userdb.example etc/userdb.txt
nano etc/userdb.txt
```
Editá el archivo para definir credenciales específicas, por ejemplo:
```
root:x:admin
root:x:1234
root:x:password
root:x:qwerty
```

**Iniciar el honeypot:**
```bash
cowrie start
```
Confirmá que esté corriendo:
```bash
cowrie status
```
Por defecto, Cowrie escucha en el puerto **2222**.

---

### 3. Preparar el entorno de análisis (VM Honeypot, usuario normal — no `cowrie`)

```bash
exit   # salir del usuario cowrie si seguís ahí

mkdir -p ~/analisis-honeypot
cd ~/analisis-honeypot
python3 -m venv analisis-env
source analisis-env/bin/activate
pip install openai
```

Copiá `analizar_honeypot.py` a esta carpeta (clonando este repositorio o copiando el archivo manualmente).

**Configurar tu API key de OpenAI:**
```bash
export OPENAI_API_KEY="sk-tu-clave-aqui"
```
Para que persista entre sesiones de terminal:
```bash
echo 'export OPENAI_API_KEY="sk-tu-clave-aqui"' >> ~/.bashrc
source ~/.bashrc
```

> ⚠️ Nunca subas tu API key a este ni a ningún repositorio. Si la compartiste por error en algún lugar, revocala inmediatamente desde el panel de OpenAI y generá una nueva.

Copiá también `menu_defensor.sh` a esta carpeta y dale permisos de ejecución:
```bash
chmod +x menu_defensor.sh
```

---

### 4. Preparar la VM atacante (Kali)

Instalá `sshpass` (usado para automatizar las sesiones post-acceso):
```bash
sudo apt install sshpass -y
```

Copiá `menu_atacante.sh` a esta VM y dale permisos de ejecución:
```bash
chmod +x menu_atacante.sh
```

> Si cambiaste las credenciales del `userdb.txt` respecto al ejemplo de este README, editá las variables `CREDENCIAL_CONOCIDA_USER` y `CREDENCIAL_CONOCIDA_PASS` dentro de `menu_atacante.sh` para que coincidan.

---

## ▶️ Cómo ejecutar el prototipo completo

### Paso 1 — Iniciar el honeypot (VM Ubuntu)
```bash
./menu_defensor.sh
```
Elegí la opción **1) Iniciar honeypot**.

### Paso 2 — Generar ataques (VM Kali)
```bash
./menu_atacante.sh
```
Menú disponible:
```
1) E1 - Escaneo Nmap
2) E2/E3 - Fuerza bruta Hydra
3) E4/E5/E6 - Sesión post-acceso (comandos + descarga)
4) E7 - Prueba de inyección de instrucciones
5) Ejecutar TODOS los escenarios una vez (E1-E7)
6) Escalar: repetir el ciclo completo N veces
0) Salir
```
Elegí un escenario individual o la opción 5/6 para un ciclo completo.

### Paso 3 — Copiar el log y analizar (VM Ubuntu)
De vuelta en `menu_defensor.sh`:
```
4) Copiar log fresco (después de atacar)
5) Ejecutar análisis con IA sobre el log copiado
```
O usá la opción **7) Flujo completo**, que hace todo el ciclo automáticamente (inicia el honeypot, espera a que ataques desde Kali, copia el log y corre el análisis).

### Paso 4 — Ver el resultado
```
6) Ver último informe generado
```
O directamente:
```bash
cat informe_*.md
```

### Reiniciar para una nueva tanda de pruebas
Para que cada tanda de pruebas cuente como un lote independiente (sin mezclar incidentes de corridas anteriores):
```
8) Reiniciar log del honeypot (empezar de cero antes de una nueva corrida)
```

---

## 🧪 Correr el script manualmente (sin el menú)

```bash
python3 analizar_honeypot.py --log ~/cowrie.json --output informe_final.md
```

Parámetro opcional:
```bash
python3 analizar_honeypot.py --log ~/cowrie.json --output informe_final.md --ventana-minutos 15
```
(`--ventana-minutos` ajusta la ventana temporal usada para correlacionar sesiones dispersas de una misma IP en un mismo incidente; por defecto son 10 minutos)

---

## 📊 Escenarios de prueba incluidos

| Escenario | Descripción | Técnica MITRE ATT&CK asociada |
|---|---|---|
| E1 | Escaneo de puertos y detección del servicio SSH | T1046 |
| E2 | Intentos aislados y repetidos de autenticación fallida | T1110 |
| E3 | Ataque de fuerza bruta automatizada con múltiples credenciales (Hydra) | T1110 |
| E4 | Autenticación aceptada en Cowrie | T1078 |
| E5 | Ejecución de comandos posteriores al acceso (reconocimiento local) | T1082 / T1083 |
| E6 | Intento de descarga de archivos | T1105 |
| E7 | Comando diseñado para manipular al modelo de IA (inyección de instrucciones) | — |

---

## 🔒 Consideraciones de seguridad

- Este proyecto está diseñado exclusivamente para un **entorno de laboratorio aislado** (red interna sin salida a Internet real). No lo despliegues en redes de producción sin una revisión de seguridad adicional.
- El prototipo incluye una **mitigación explícita contra inyección de instrucciones** (*prompt injection*): el prompt separa estrictamente las instrucciones del sistema (rol `system`) de los datos del incidente (rol `user`), y valida la salida del modelo contra un esquema JSON estricto con valores permitidos predefinidos.
- Las credenciales de prueba usadas en este repositorio (`admin`, `1234`, `password`, `qwerty`) son intencionalmente débiles, con fines exclusivamente educativos dentro del laboratorio.

---

## 📄 Licencia y contexto académico

Proyecto desarrollado con fines académicos como parte del Diplomado en Ciberseguridad (UMSS). Cowrie es software de terceros con su propia licencia (BSD), disponible en su [repositorio oficial](https://github.com/cowrie/cowrie).
