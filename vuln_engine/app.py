"""
Motor de Reportes para la Mitigación de Vulnerabilidades
Flask Application — Punto de entrada principal

Pipeline: Léxico → Sintáctico → Semántico → Clasificación → Generación de Acciones
"""

from flask import Flask, request, jsonify, render_template, abort
from modules import (
    analizar_lexico,
    analizar_sintactico,
    analizar_semantico,
    clasificar,
    generar_resultados,
    reporte_a_dict
)

app = Flask(__name__)
app.config["JSON_ENSURE_ASCII"] = False
app.config["JSONIFY_PRETTYPRINT_REGULAR"] = True

# ─── Historial en memoria (en producción usar DB) ───────────────────────────
historial_reportes = []


# ─── Función núcleo del pipeline ─────────────────────────────────────────────
def ejecutar_pipeline(texto: str) -> dict:
    """Ejecuta las 5 fases del motor de reportes y retorna el resultado final."""

    # FASE 1: Análisis Léxico
    resultado_lexico = analizar_lexico(texto)

    # FASE 2: Análisis Sintáctico
    estructura = analizar_sintactico(resultado_lexico, texto)

    # FASE 3: Análisis Semántico
    resultado_semantico = analizar_semantico(estructura)

    # FASE 4: Clasificación por Reglas
    resultado_clasificacion = clasificar(resultado_semantico, estructura)

    # FASE 5: Generación de Resultados y Acciones
    reporte = generar_resultados(
        texto_original=texto,
        resultado_lexico=resultado_lexico,
        estructura=estructura,
        resultado_semantico=resultado_semantico,
        resultado_clasificacion=resultado_clasificacion
    )

    return reporte_a_dict(reporte)


# ─── Rutas Web (HTML) ────────────────────────────────────────────────────────
@app.route("/")
def index():
    """Dashboard principal del motor de reportes."""
    return render_template("index.html")


# ─── API REST ────────────────────────────────────────────────────────────────
@app.route("/api/analizar", methods=["POST"])
def api_analizar():
    """
    POST /api/analizar
    Body JSON: { "reporte": "texto del reporte de vulnerabilidades..." }
    Ejecuta el pipeline completo y retorna el reporte con acciones de mitigación.
    """
    data = request.get_json(silent=True)

    if not data or "reporte" not in data:
        return jsonify({
            "error": "Se requiere el campo 'reporte' en el body JSON.",
            "ejemplo": {"reporte": "CVE-2024-1234 crítico afecta servidor 192.168.1.10 puerto 443..."}
        }), 400

    texto = data["reporte"].strip()
    if not texto:
        return jsonify({"error": "El campo 'reporte' no puede estar vacío."}), 400

    if len(texto) > 50_000:
        return jsonify({"error": "El reporte excede el límite de 50,000 caracteres."}), 413

    resultado = ejecutar_pipeline(texto)

    # Guardar en historial
    historial_reportes.append(resultado)
    if len(historial_reportes) > 100:
        historial_reportes.pop(0)

    return jsonify(resultado), 200


@app.route("/api/analizar/lexico", methods=["POST"])
def api_lexico():
    """POST /api/analizar/lexico — Solo fase 1: análisis léxico."""
    data = request.get_json(silent=True)
    if not data or "reporte" not in data:
        return jsonify({"error": "Campo 'reporte' requerido."}), 400

    rl = analizar_lexico(data["reporte"])
    return jsonify({
        "tokens_total": rl.resumen["total_tokens"],
        "tipos": rl.resumen["tipos"],
        "cves": rl.cves,
        "ips": rl.ips,
        "puertos": rl.puertos,
        "versiones": rl.versiones,
        "terminos_vulnerabilidad": rl.terminos_vulnerabilidad,
        "terminos_accion": rl.terminos_accion,
        "severidades_detectadas": rl.terminos_severidad,
        "tokens": [{"tipo": t.tipo, "valor": t.valor, "posicion": t.posicion}
                   for t in rl.tokens]
    })


@app.route("/api/analizar/sintactico", methods=["POST"])
def api_sintactico():
    """POST /api/analizar/sintactico — Fases 1 + 2."""
    data = request.get_json(silent=True)
    if not data or "reporte" not in data:
        return jsonify({"error": "Campo 'reporte' requerido."}), 400

    rl = analizar_lexico(data["reporte"])
    es = analizar_sintactico(rl, data["reporte"])

    return jsonify({
        "estadisticas": es.estadisticas,
        "formato_json": es.formatos["json"],
        "formato_tabla": es.formatos["tabla"]
    })


@app.route("/api/analizar/semantico", methods=["POST"])
def api_semantico():
    """POST /api/analizar/semantico — Fases 1 + 2 + 3."""
    data = request.get_json(silent=True)
    if not data or "reporte" not in data:
        return jsonify({"error": "Campo 'reporte' requerido."}), 400

    rl = analizar_lexico(data["reporte"])
    es = analizar_sintactico(rl, data["reporte"])
    rs = analizar_semantico(es)

    return jsonify({
        "resumen": rs.resumen_semantico,
        "interpretaciones": [
            {
                "nodo_id": i.nodo_id,
                "score": i.puntuacion_riesgo,
                "nivel": i.nivel_riesgo,
                "urgencia": i.urgencia,
                "impacto": i.impacto_estimado,
                "reglas_activadas": i.reglas_activadas
            }
            for i in rs.interpretaciones
        ]
    })


@app.route("/api/historial", methods=["GET"])
def api_historial():
    """GET /api/historial — Lista los últimos reportes analizados."""
    resumen = [
        {
            "id": r["id_reporte"],
            "timestamp": r["timestamp"],
            "nivel_riesgo": r["resumen_ejecutivo"]["nivel_riesgo_global"],
            "score": r["resumen_ejecutivo"]["score_global"],
            "vulnerabilidades": r["resumen_ejecutivo"]["total_vulnerabilidades"],
            "acciones": r["resumen_ejecutivo"]["total_acciones_generadas"]
        }
        for r in historial_reportes
    ]
    return jsonify({"total": len(resumen), "reportes": resumen[::-1]})  # más reciente primero


@app.route("/api/historial/<id_reporte>", methods=["GET"])
def api_reporte_detalle(id_reporte: str):
    """GET /api/historial/<id> — Obtiene un reporte completo por ID."""
    for r in historial_reportes:
        if r["id_reporte"] == id_reporte:
            return jsonify(r)
    abort(404)


@app.route("/api/health", methods=["GET"])
def api_health():
    """GET /api/health — Estado del servicio."""
    return jsonify({
        "status": "ok",
        "servicio": "Motor de Reportes para Mitigación de Vulnerabilidades",
        "version": "1.0.0",
        "pipeline": ["léxico", "sintáctico", "semántico", "clasificación", "generación"],
        "reportes_en_historial": len(historial_reportes)
    })


@app.errorhandler(404)
def not_found(e):
    return jsonify({"error": "Recurso no encontrado."}), 404


@app.errorhandler(405)
def method_not_allowed(e):
    return jsonify({"error": "Método HTTP no permitido."}), 405


if __name__ == "__main__":
    print("=" * 60)
    print("  Motor de Reportes — Mitigación de Vulnerabilidades")
    print("  Pipeline: Léxico → Sintáctico → Semántico →")
    print("            Clasificación → Generación de Acciones")
    print("=" * 60)
    app.run(debug=True, host="0.0.0.0", port=5000)
