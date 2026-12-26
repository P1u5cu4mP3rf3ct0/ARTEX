# ARTEX

Sistema autónomo de pruebas de penetración con IA (backend en Go + frontend Next.js)

🌐 **Demostración en directo**: https://artex-demo.vercel.app/

---

## Resumen de capturas

> Para ver la interacción completa, visita la [demostración en línea](https://artex-demo.vercel.app/).

| Panel de control (resumen / uso de tokens / flujo de actividad) | Lista de tareas |
| :---: | :---: |
| ![Panel de control](screenshots/dashboard.png) | ![Tareas](screenshots/tasks.png) |

| Ejecución de tareas (sesión / llamadas a herramientas) | Grafo de exploración |
| :---: | :---: |
| ![Ejecución](screenshots/sessions.png) | ![Grafo](screenshots/graph.png) |

| Hallazgos | Activos |
| :---: | :---: |
| ![Hallazgos](screenshots/findings.png) | ![Activos](screenshots/assets.png) |

| Mapa de cobertura de activos (disposición dirigida por fuerzas, destacados de pruebas, contraer/expandir nodos) |
| :---: |
| ![Cobertura de activos](screenshots/assets_test.png) |

| Registro de tráfico | Conversación con supervisión humana |
| :---: | :---: |
| ![Tráfico](screenshots/traffic.png) | ![Chat](screenshots/chat.png) |

| Gestión de agentes | Configuración de LLM |
| :---: | :---: |
| ![Agente](screenshots/agents.png) | ![LLM](screenshots/llm.png) |

| Aprobación de intercepción | Registros del backend |
| :---: | :---: |
| ![Intercepción](screenshots/intercept.png) | ![Registros](screenshots/logs.png) |

---

## Detalles del registro de aprobaciones

Los «Approval Records» globales y las «Intercept Approvals» a nivel de tarea, así como las tarjetas de aprobación en las conversaciones, pueden expandirse para ver los detalles. La estructura sigue el componente usado en el [componente de detalle de aprobaciones de AegisHook](https://github.com/RuoJi6/AegisHook/blob/main/web/src/components/CallDetail.vue), utilizando el componente y el tema de ARTEX.

---

## Sincronización de activos (ScopeSentry)

Permite la sincronización directa de datos de activos desde [ScopeSentry](https://github.com/Autumn-27/ScopeSentry), lo que evita recopilaciones duplicadas:
- En la página **Asset Sync**, introduce la dirección de ScopeSentry y la clave API para conectar el origen de datos.
- Elige los destinos de sincronización y los tipos de activos (dominios / subdominios / IP / puertos / sitios / puntos finales…) por **Project** o **Task**.
- Importa con un clic y fusiona según el ámbito de activos de la empresa, haciendo que los activos puedan utilizarse directamente en el grafo de activos de ARTEX para los agentes.

---

## Instalación

> Requiere una base de datos **PostgreSQL**; configura el **LLM** (define `ANTHROPIC_API_KEY` o `OPENAI_API_KEY`, también configurable desde la interfaz).

### Método 1: Script de instalación con un clic (recomendado)

```bash
git clone https://github.com/P1u5cu4mP3rf3ct0/ARTEX.git
cd ARTEX
./install.sh
```
El script hará lo siguiente:
- Detectará o instalará automáticamente Docker → permitirá elegir **① Full Docker** o **② Local Build**:
  - **① Full Docker**: Solicitará una contraseña de Postgres (pulsa Intro para generar una aleatoria) → escribirá automáticamente `.env` → `docker compose up -d`.
  - **② Local Build**: Permitirá elegir una base de datos (existente o iniciada con Docker) → generará `config.json` → compilará el binario de Go → iniciará el proceso.
Tras la instalación, abre **http://localhost:8787** (en la primera visita, ve a `/setup` para establecer la contraseña de administrador).

### Método 2: Docker Compose (manual)

```bash
git clone https://github.com/P1u5cu4mP3rf3ct0/ARTEX.git
cd ARTEX
cp .env.example .env          # rellena POSTGRES_PASSWORD, ANTHROPIC_API_KEY opcional
docker compose up -d          # descarga la imagen de autumn27/artex + postgres
# → http://localhost:8787
```
La imagen incluye herramientas comunes (ripgrep, curl, vim, npm, nmap…). `./skills` y `./data` se montan para conservar los datos.

### Configuración remota de MCP

Puedes seleccionar `http` (Streamable HTTP) o `sse` (SSE heredado) en los ajustes del sistema. Los servicios SSE suelen usar `GET /sse` para establecer un flujo de eventos y luego reciben solicitudes JSON-RPC mediante `/message?sessionId=...`. Configura la URL como `/sse` y establece la cabecera `Authorization=Bearer <token>`.

### Método 3: Descargar binarios precompilados (Releases)

Descarga el zip correspondiente desde la página de [Releases](https://github.com/P1u5cu4mP3rf3ct0/ARTEX/releases), descomprime para obtener `artex` + `start.sh` (Windows: `start.bat`) + `skills/` + `config.example.json`:
```bash
cp config.example.json config.json   # rellena la conexión a la base de datos
./start.sh                           # → http://localhost:8787
```
> Usa `start.sh` / `start.bat` para iniciar; no ejecutes `./artex` directamente. Se trata de un script de demonio: cuando el programa se detiene, el código de salida determina si debe reiniciarse. El botón «actualización con un clic» de la página depende de este script.
> Ejemplo de demonio en segundo plano: `nohup ./start.sh >artex.log 2>&1 &`.

### Método 4: Compilar desde el código fuente (binario único)

```bash
# Exportación estática del frontend
cd web && npm ci && npm run build:static && cd ..
# Copiar en el directorio embebido
cp -r web/out server/webui/dist
# Compilar (usar -tags embedui para incrustar el frontend)
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
./start.sh
```

### Método 5: Paquete de lanzamiento multiplataforma

`build.sh` compila e incrusta el frontend, elimina la información de depuración y comprime el zip de distribución. El modo de lanzamiento genera paquetes zip para Linux amd64/arm64, macOS amd64/arm64 y Windows amd64:
```bash
./build.sh --release
# Salida: dist/artex-0.3.3-*.zip
```
Los binarios autoextraíbles de UPX pueden ser incompatibles con algunos núcleos de Linux, entornos de virtualización o políticas de seguridad, por lo que están desactivados de forma predeterminada. Puedes activarlos con `ARTEX_TARGETS` y `--upx` cuando hayas confirmado la compatibilidad.

---

## Actualización y mejora

> La actualización reemplaza el programa sin tocar los datos: el volumen de PostgreSQL `pgdata`, `./data` (`jwt.key` / SQLite, etc.) y `./skills` se conservan. **Las migraciones de base de datos son automáticas**: cada inicio ejecuta `schema.sql` de forma idempotente (añade columnas y crea índices si no existen).

### Método 1: Actualización con un clic desde la interfaz (recomendado)

En la página **System Settings** (barra lateral → `/system/settings`), la tarjeta **Version & Update** permite buscar e instalar nuevas versiones sin iniciar sesión en el servidor.
- Haz clic en **Update** → descarga la versión correspondiente a la plataforma actual → compara `SHA256SUMS` → realiza una prueba básica del nuevo binario → lo prepara como `artex.new` → el programa termina y `start.sh` / `start.bat` reinician automáticamente con la nueva versión.
- **Gestión de errores**: Si la verificación o la prueba básica falla, el archivo preparado se descarta y se continúa con la versión actual. Si la nueva versión falla al iniciar tres veces consecutivas, se restaura `artex.old` (el binario defectuoso permanece como `artex.failed` para depuración).
- **Revertir**: La versión anterior se conserva como `artex.old`; puedes revertir desde la interfaz. El esquema de la base de datos no se revierte.
- **Nota**: Las actualizaciones interrumpen las tareas en ejecución; realízalas durante periodos de inactividad.
- **Docker**: Actualizar el contenedor solo reemplaza el binario, no las herramientas incrustadas; después de `docker compose up -d`, el contenedor volverá a las versiones originales de la imagen. Usa `docker compose pull artex && docker compose up -d artex` para actualizar también la imagen.
- **Proxy**: Si GitHub requiere un proxy, configura un **proxy global** en la misma página; las actualizaciones se realizarán a través de él.

### Método 2: Script de actualización con un clic

```bash
cd ARTEX
./update.sh
```
El script ejecuta opcionalmente `git pull` y permite elegir **① Docker Update** o **② Local Build Update** (siguiendo el patrón de `install.sh`):
- **① Docker**: Especifica la etiqueta de imagen de destino (Intro utiliza el `ARTEX_TAG` de `.env`, cuyo valor predeterminado es `latest`) → `docker compose pull` → `docker compose up -d` (el cambio de imagen Docker activa la migración).
- **② Local**: Reconstruye los activos estáticos del frontend → vuelve a compilar `./artex` (los cambios tendrán efecto después del reinicio).

### Método 3: Actualización manual de Docker Compose

```bash
cd ARTEX
git pull                       # actualiza compose / scripts (opcional)
# Especifica la versión: define ARTEX_TAG=v0.2.0 en .env; si no, usa latest
docker compose pull artex
docker compose up -d artex     # cambia la imagen y reinicia → migración automática del esquema
docker image prune -f          # limpieza opcional de imágenes antiguas
```

### Método 4: Binario precompilado (Releases)

Descarga el nuevo zip desde [Releases](https://github.com/P1u5cu4mP3rf3ct0/ARTEX/releases), detén el proceso antiguo, reemplaza `artex` y `skills/` (conserva `config.json` y `data/`) y reinicia:
```bash
cp -r <extracted>/skills ./ && cp <extracted>/artex ./
./start.sh
```

### Método 5: Compilar desde el código fuente

```bash
git pull
cd web && npm ci && npm run build:static && cd ..
cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
# Reiniciar
./start.sh
```

---

## Configuración

**Base de datos** (`config.json` o mediante la variable de entorno `ARTEX_PG_DSN`):
```json
{
  "database": {
    "host": "127.0.0.1",
    "port": 5432,
    "user": "artex",
    "password": "yourpass",
    "dbname": "artex",
    "sslmode": "disable"
  }
}
```
**LLM**: `export ANTHROPIC_API_KEY=sk-...` (o `OPENAI_API_KEY`), también configurable en la página **LLM Configuration** de la interfaz.
Opcional: `ARTEX_LLM_PROVIDER`, `ARTEX_LLM_MODEL`, `ARTEX_LLM_BASE_URL`, `ARTEX_LLM_PROXY`.
**Concurrencia**: El número de trabajadores por tarea puede configurarse en **System Settings** (valor predeterminado: 3).
**Parámetros comunes**: `./start.sh -addr :8787 -proxy :8788` (se pasa directamente a `artex`).

### Despliegue con proxy inverso (HTTPS / exposición exclusiva del puerto 443)

El frontend y la API/SSE comparten el mismo puerto del backend (por defecto `:8787`). El flujo de actividad en tiempo real usa el mismo origen, por lo que **no es necesario configurar `NEXT_PUBLIC_SSE_BASE`**. Expón solo el puerto 443 hacia el exterior y mantén el 8787 como interno.
SSE requiere desactivar el almacenamiento en búfer; de lo contrario, los navegadores pueden conectarse pero no recibir eventos. Ejemplo con Nginx:
```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        # Configuración crítica de SSE:
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```
Solo configura `NEXT_PUBLIC_SSE_BASE` durante la compilación si SSE debe usar otro origen.

---

## Desarrollo

### Repetición manual de pruebas de vulnerabilidades

La pestaña «Re‑test» en la página de detalles de vulnerabilidad de una tarea permite paginar para seleccionar vulnerabilidades, consultar las conclusiones y evidencias históricas e iniciar manualmente una nueva prueba. Después de iniciarla, la pestaña muestra un indicador de carga y el estado «Re‑testing». Cuando se confirma una corrección, el estado de la vulnerabilidad se actualiza automáticamente.
- Haz clic en «Re‑test» en una fila de vulnerabilidad o en la sección de detalles para abrir una sesión dedicada del agente de nueva prueba.
- Las compilaciones nuevas incluyen un agente «retester» preconfigurado (`retester`) que puede personalizarse en Agent Management (prompt, LLM, presupuesto, herramientas).
- Cuando una sesión de nueva prueba termina con «Fixed», el estado de la vulnerabilidad cambia automáticamente a «Fixed».

### Ejecución y pruebas locales

```bash
./dev.sh    # backend (:8787) + proxy de tráfico (:8788) + frontend next dev (:5173) → http://localhost:5173
```
- Backend: `go run ./cmd/artex` (omite `-tags embedui` para no incrustar el frontend).
- Frontend: `cd web && npm run dev` (API dirigida al backend, recarga en caliente).
- Pruebas: `go test ./...`
- Vista previa simulada (sin backend): `cd web && NEXT_PUBLIC_MOCK=1 npm run dev`

---

## Arquitectura del sistema

ARTEX es un **sistema autónomo de pruebas de penetración dirigido por LLM**: backend monolítico en Go (que incrusta el frontend Next.js) + PostgreSQL. Las capacidades de los agentes proceden del SDK [`norma`](https://github.com/Autumn-27/norma) (`agentcore`, `tool`, `permission`, `harness`, `memory`, `transcript`). El núcleo cuenta con una **arquitectura de grafo dual** y dos mecanismos autónomos:
- **Intercambio de información a nivel de proceso entre trabajadores**
- **Lista de tareas compartida de varias rondas del planificador para cadenas de ataques estables**

### Capas generales
```mermaid
flowchart TB
  subgraph FE["Frontend Next.js (binario incrustado con go:embed)"]
    UI["Panel · Tareas · Activos · Mapa de cobertura · Tráfico · Espacios de trabajo · Ajustes del sistema"]
  end
  subgraph SRV["Servidor (Go net/http)"]
    API["REST /api/*   Autenticación JWT   SSE"]
    ENG["Bucle de planificación del motor"]
    MGR["Gestor del ciclo de vida de tareas, motor y almacenamiento"]
  end
  subgraph AG["Agente (SDK norma)"]
    GO["Objetivos – descomposición del objetivo y extracción del ámbito"]
    PL["Planificador – generador único de intenciones"]
    WK["Trabajador – ejecutor ×N"]
    MA["Agente principal – supervisión humana"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["Grafo de activos – activos / empresas / ámbito de tarea"]
    EGRAPH["Grafo de exploración – nodos / aristas"]
  end
  subgraph SUB["Subsistemas de soporte"]
    PROXY["Proxy de registro de tráfico – MITM + CA"]
    GUARD["Guardia / Intercepción – aprobación de herramientas"]
    ENR["Enriquecimiento – enriquecimiento DNS / HTTP asincrónico"]
    EXT["MCP · Habilidades · Memoria · Informes"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"Bash / HTTP full trace"| PROXY
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```
| Capa | Responsabilidad |
|---|---|
| **Frontend** | Exportación estática de Next.js, incrustada mediante `go:embed`; visualiza tareas, activos, grafo de exploración, mapa de cobertura y diálogo con supervisión humana |
| **Servidor** | Enrutamiento con `net/http`, autenticación JWT y SSE; `Manager` alberga el ciclo de vida de tareas, motor y almacén de base de datos |
| **Motor** | `plannerLoop` por tarea + N goroutines de trabajadores; recuperación de intenciones, tiempo de espera, pausa y vaciado |
| **Agente** | Goals / Planner / Worker / MainAgent; `ToolSet` expone el grafo dual a las herramientas del LLM |
| **BD** | Grafo dual persistido en Postgres; esquema reconstruido de forma idempotente en cada inicio |
| **Soporte** | Proxy MITM, puerta de aprobación, enriquecimiento asincrónico, MCP/skills/memory/report |

### Arquitectura de grafo dual
- **Grafo de activos** (compartido globalmente): Los nodos representan `root_domain / subdomain / ip / service / app / endpoint`, agrupados por empresa. Las relaciones padre-hijo y las claves de deduplicación se calculan automáticamente.
- **Grafo de exploración** (por tarea): Los nodos representan `goal / intent / fact / finding / hint`; las aristas (`spawns`, `derived_from`, `yields`, `proves`) forman una cadena de procedencia.
- **Anclajes** conectan los nodos de exploración con activos específicos, permitiendo consultas tanto hacia delante (qué activos se están probando) como hacia atrás (qué intenciones o hechos están relacionados con un activo). Esto permite visualizar la cobertura de activos y la integridad de las pruebas.

---

## Comunidad

Escanea el código QR para seguir la cuenta pública de WeChat **SecSentry**; envía un mensaje privado para unirte al grupo.

![WeChat SecSentry](screenshots/wx.png)

---

## Referencias

https://github.com/oritera/Cairn

---

## Licencia y aviso legal

### Licencia de código abierto

Este proyecto está licenciado bajo la **GNU Affero General Public License v3.0 (AGPL‑3.0)**. Consulta el archivo `LICENSE` situado en la raíz del repositorio para conocer los términos completos. Las obras derivadas también deben ser de código abierto según la licencia AGPL‑3.0 y, si proporcionas el software como servicio de red, debes poner todo el código fuente a disposición de los usuarios.

> **Importante**: La licencia no restringe el propósito de uso. Los siguientes límites de uso y el aviso legal son condiciones adicionales del autor que debes cumplir.

### Usos permitidos
- Leer, estudiar e investigar el código fuente.
- Ejecutarlo localmente en un entorno aislado para realizar comprobaciones técnicas.
- Aprendizaje personal, investigación académiva, revisión de código y fines no maliciosos.

### Acciones prohibidas
- Escanear, sondear, explotar o atacar cualquier sistema o sitio web en línea (autorizado o no).
- Usar esta herramienta para pruebas de penetración reales, operaciones de red team o entornos de producción.
- Actividades ilegales como la intrusión no autorizada, el robo de datos, el ransomware, la denegación de servicio o cualquier conducta maliciosa.
- Vulnerar las leyes o normativas aplicables de tu jurisdicción.

### Responsabilidad de cumplimiento
Debes cumplir todas las leyes locales relativas a ciberseguridad, protección de datos y delitos informáticos. El autor y los colaboradores no se responsabilizan de los daños, pérdidas de datos, daños al sistema ni consecuencias legales derivados del uso de esta herramienta.

### Aviso legal
El proyecto se proporciona **TAL CUAL**, sin garantías expresas ni implícitas de ningún tipo. Los autores y colaboradores no serán responsables de pérdidas directas ni indirectas, pérdida de datos, daños al sistema o litigios derivados de cualquier uso de la herramienta, tanto si es adecuado como si no lo es.
