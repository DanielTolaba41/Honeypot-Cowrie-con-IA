#!/bin/bash
# =============================================================================
# menu_defensor.sh
# Menú de operación para la VM del honeypot (Ubuntu).
# Automatiza: iniciar/detener Cowrie, copiar el log, correr el análisis con IA.
#
# Instalación (una sola vez):
#   chmod +x menu_defensor.sh
#   ./menu_defensor.sh
#
# Requiere que ya existan:
#   - Usuario "cowrie" con Cowrie instalado en /home/cowrie/cowrie
#   - Carpeta ~/analisis-honeypot con el entorno virtual "analisis-env"
#   - Un archivo .env en ~/analisis-honeypot con: OPENAI_API_KEY=sk-...
# =============================================================================

set -e

RUTA_COWRIE="/home/cowrie/cowrie"
RUTA_LOG_ORIGEN="$RUTA_COWRIE/var/log/cowrie/cowrie.json"
RUTA_ANALISIS="$HOME/analisis-honeypot"
RUTA_LOG_COPIA="$HOME/cowrie.json"
ARCHIVO_ENV="$RUTA_ANALISIS/.env"

cargar_api_key() {
    if [ -f "$ARCHIVO_ENV" ]; then
        export $(grep -v '^#' "$ARCHIVO_ENV" | xargs)
    fi
    if [ -z "$OPENAI_API_KEY" ]; then
        echo "No se encontró OPENAI_API_KEY."
        read -sp "Pegá tu API key de OpenAI: " key
        echo ""
        export OPENAI_API_KEY="$key"
        echo "OPENAI_API_KEY=$key" > "$ARCHIVO_ENV"
        echo "Guardada en $ARCHIVO_ENV para la próxima vez."
    fi
}

iniciar_honeypot() {
    echo ">> Iniciando Cowrie..."
    sudo su - cowrie -c "cd ~/cowrie && source cowrie-env/bin/activate && cowrie start"
    echo ">> Listo. Cowrie debería estar escuchando en el puerto 2222."
}

detener_honeypot() {
    echo ">> Deteniendo Cowrie..."
    sudo su - cowrie -c "cd ~/cowrie && source cowrie-env/bin/activate && cowrie stop"
}

estado_honeypot() {
    echo ">> Estado de Cowrie:"
    sudo su - cowrie -c "cd ~/cowrie && source cowrie-env/bin/activate && cowrie status"
}

copiar_log() {
    echo ">> Copiando log fresco de Cowrie..."
    sudo cp "$RUTA_LOG_ORIGEN" "$RUTA_LOG_COPIA"
    sudo chown "$(whoami)":"$(whoami)" "$RUTA_LOG_COPIA"
    LINEAS=$(wc -l < "$RUTA_LOG_COPIA")
    echo ">> Copiado a $RUTA_LOG_COPIA ($LINEAS líneas de eventos)."
}

correr_analisis() {
    cargar_api_key
    echo ">> Corriendo el análisis con IA (esto puede tardar según la cantidad de sesiones)..."
    cd "$RUTA_ANALISIS"
    source analisis-env/bin/activate
    TIMESTAMP=$(date +%Y%m%d_%H%M%S)
    SALIDA="informe_${TIMESTAMP}.md"
    python3 analizar_honeypot.py --log "$RUTA_LOG_COPIA" --output "$SALIDA"
    echo ">> Informe generado: $RUTA_ANALISIS/$SALIDA"
    echo "$SALIDA" > .ultimo_informe
}

ver_ultimo_informe() {
    if [ -f "$RUTA_ANALISIS/.ultimo_informe" ]; then
        ULTIMO=$(cat "$RUTA_ANALISIS/.ultimo_informe")
        less "$RUTA_ANALISIS/$ULTIMO"
    else
        echo "Todavía no generaste ningún informe en esta sesión de terminal."
    fi
}

reiniciar_log() {
    echo ">> Esto va a DETENER el honeypot, BORRAR el log acumulado (cowrie.json) y volver a iniciarlo vacío."
    echo ">> Usá esto antes de una nueva corrida de pruebas, así no volvés a analizar (ni pagar) incidentes viejos."
    read -p "¿Confirmás? (s/n): " confirmacion
    if [ "$confirmacion" != "s" ]; then
        echo "Cancelado."
        return
    fi
    detener_honeypot
    sudo rm -f "$RUTA_LOG_ORIGEN"
    iniciar_honeypot
    echo ">> Log reiniciado. El honeypot vuelve a escribir desde cero."
}

flujo_completo() {
    iniciar_honeypot
    echo ""
    echo "Honeypot listo. Andá a la VM de Kali y ejecutá los escenarios de ataque."
    read -p "Presioná ENTER cuando hayas terminado de atacar para copiar el log y analizar..." _
    copiar_log
    correr_analisis
}

while true; do
    echo ""
    echo "======================================"
    echo "   MENÚ — Prototipo Honeypot + IA"
    echo "======================================"
    echo "1) Iniciar honeypot"
    echo "2) Detener honeypot"
    echo "3) Ver estado del honeypot"
    echo "4) Copiar log fresco (después de atacar)"
    echo "5) Ejecutar análisis con IA sobre el log copiado"
    echo "6) Ver último informe generado"
    echo "7) Flujo completo (iniciar → esperar ataque → copiar → analizar)"
    echo "8) Reiniciar log del honeypot (empezar de cero antes de una nueva corrida)"
    echo "0) Salir"
    echo "======================================"
    read -p "Elegí una opción: " opcion

    case $opcion in
        1) iniciar_honeypot ;;
        2) detener_honeypot ;;
        3) estado_honeypot ;;
        4) copiar_log ;;
        5) correr_analisis ;;
        6) ver_ultimo_informe ;;
        7) flujo_completo ;;
        8) reiniciar_log ;;
        0) echo "Chau."; exit 0 ;;
        *) echo "Opción no válida." ;;
    esac
done
