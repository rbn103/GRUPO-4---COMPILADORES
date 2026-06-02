"""
Módulo 3: Análisis Semántico
Interpreta el significado de las vulnerabilidades y asigna niveles de riesgo (0–10).
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional
from .sintactico import EstructuraSintáctica, NodoVulnerabilidad


# Reglas semánticas de riesgo
REGLAS_RIESGO = [
    # (condición_fn, puntos, descripción)
    (lambda n: n.identificador is not None,                            3.0, "CVE identificado formalmente"),
    (lambda n: "RCE" in " ".join(n.terminos_clave).upper(),           3.0, "Ejecución remota de código"),
    (lambda n: "ransomware" in " ".join(n.terminos_clave).lower(),    2.5, "Ransomware detectado"),
    (lambda n: "zero-day" in " ".join(n.terminos_clave).lower(),      3.0, "Zero-day vulnerability"),
    (lambda n: "privilege" in " ".join(n.terminos_clave).lower() or
               "escalation" in " ".join(n.terminos_clave).lower(),    2.0, "Escalada de privilegios"),
    (lambda n: len(n.afectados) >= 3,                                 1.5, "Múltiples sistemas afectados"),
    (lambda n: len(n.afectados) == 1 and n.afectados[0] != "No especificado", 0.5, "Sistema afectado identificado"),
    (lambda n: len(n.puertos) > 0,                                    0.5, "Puertos expuestos identificados"),
    (lambda n: "crítico" in n.severidad_raw or "critical" in n.severidad_raw, 3.0, "Severidad crítica declarada"),
    (lambda n: "alto" in n.severidad_raw or "high" in n.severidad_raw,       2.0, "Severidad alta declarada"),
    (lambda n: "medio" in n.severidad_raw or "medium" in n.severidad_raw,    1.0, "Severidad media declarada"),
    (lambda n: "injection" in " ".join(n.terminos_clave).lower() or
               "sqli" in " ".join(n.terminos_clave).lower(),          2.0, "Ataque de inyección"),
    (lambda n: "XSS" in " ".join(n.terminos_clave).upper(),           1.5, "Cross-site scripting"),
    (lambda n: "backdoor" in " ".join(n.terminos_clave).lower(),      2.5, "Backdoor detectado"),
    (lambda n: "DDoS" in " ".join(n.terminos_clave).upper() or
               "denial" in " ".join(n.terminos_clave).lower(),        1.5, "Denegación de servicio"),
]


@dataclass
class InterpretaciónSemántica:
    nodo_id: str
    puntuacion_riesgo: float          # 0.0 – 10.0
    nivel_riesgo: str                 # CRÍTICO, ALTO, MEDIO, BAJO, INFORMATIVO
    reglas_activadas: List[str]
    impacto_estimado: str
    urgencia: str                     # INMEDIATA, ALTA, MEDIA, BAJA
    descripcion_semantica: str


@dataclass
class ResultadoSemántico:
    interpretaciones: List[InterpretaciónSemántica]
    riesgo_global: float
    nivel_global: str
    resumen_semantico: Dict


def _nivel_desde_puntuacion(score: float) -> str:
    if score >= 8.0:   return "CRÍTICO"
    if score >= 6.0:   return "ALTO"
    if score >= 4.0:   return "MEDIO"
    if score >= 2.0:   return "BAJO"
    return "INFORMATIVO"


def _urgencia_desde_nivel(nivel: str) -> str:
    return {"CRÍTICO": "INMEDIATA", "ALTO": "ALTA", "MEDIO": "MEDIA",
            "BAJO": "BAJA", "INFORMATIVO": "BAJA"}.get(nivel, "MEDIA")


def _descripcion_impacto(score: float, reglas: List[str]) -> str:
    if score >= 8.0:
        return "Riesgo extremo: el sistema puede ser comprometido completamente. Acción inmediata requerida."
    if score >= 6.0:
        return "Riesgo alto: datos sensibles o servicios críticos están en peligro. Requiere atención urgente."
    if score >= 4.0:
        return "Riesgo moderado: la vulnerabilidad puede ser explotada bajo condiciones específicas."
    if score >= 2.0:
        return "Riesgo bajo: exposición limitada. Monitorear y programar remediación."
    return "Informativo: sin impacto operativo significativo detectado."


def analizar_semantico(estructura: EstructuraSintáctica) -> ResultadoSemántico:
    """
    Fase 3: Análisis semántico.
    Interpreta el significado y riesgo real de cada vulnerabilidad estructurada.
    """
    interpretaciones = []

    for nodo in estructura.nodos:
        puntuacion = 0.0
        reglas_activadas = []

        for condicion, puntos, descripcion in REGLAS_RIESGO:
            try:
                if condicion(nodo):
                    puntuacion += puntos
                    reglas_activadas.append(f"+{puntos} → {descripcion}")
            except Exception:
                pass

        # Normalizar a escala 0-10
        puntuacion = min(round(puntuacion, 1), 10.0)
        nivel = _nivel_desde_puntuacion(puntuacion)
        urgencia = _urgencia_desde_nivel(nivel)

        interp = InterpretaciónSemántica(
            nodo_id=nodo.id,
            puntuacion_riesgo=puntuacion,
            nivel_riesgo=nivel,
            reglas_activadas=reglas_activadas,
            impacto_estimado=_descripcion_impacto(puntuacion, reglas_activadas),
            urgencia=urgencia,
            descripcion_semantica=f"Vulnerabilidad tipo {nodo.tipo} con score de riesgo {puntuacion}/10."
        )
        interpretaciones.append(interp)

    # Riesgo global = máximo de todos los nodos
    if interpretaciones:
        riesgo_global = max(i.puntuacion_riesgo for i in interpretaciones)
    else:
        riesgo_global = 0.0

    nivel_global = _nivel_desde_puntuacion(riesgo_global)

    resumen = {
        "total_vulnerabilidades": len(interpretaciones),
        "riesgo_global": riesgo_global,
        "nivel_global": nivel_global,
        "distribucion": {
            "CRÍTICO": sum(1 for i in interpretaciones if i.nivel_riesgo == "CRÍTICO"),
            "ALTO":    sum(1 for i in interpretaciones if i.nivel_riesgo == "ALTO"),
            "MEDIO":   sum(1 for i in interpretaciones if i.nivel_riesgo == "MEDIO"),
            "BAJO":    sum(1 for i in interpretaciones if i.nivel_riesgo == "BAJO"),
            "INFORMATIVO": sum(1 for i in interpretaciones if i.nivel_riesgo == "INFORMATIVO"),
        }
    }

    return ResultadoSemántico(
        interpretaciones=interpretaciones,
        riesgo_global=riesgo_global,
        nivel_global=nivel_global,
        resumen_semantico=resumen
    )
