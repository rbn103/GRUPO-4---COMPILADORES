"""
Módulo 4: Clasificación basada en Reglas
Categoriza las vulnerabilidades en niveles de prioridad (P1–P4).
"""

from dataclasses import dataclass
from typing import List, Dict
from .semantico import ResultadoSemántico, InterpretaciónSemántica
from .sintactico import EstructuraSintáctica


@dataclass
class VulnerabilidadClasificada:
    nodo_id: str
    prioridad: str        # P1, P2, P3, P4
    nivel_riesgo: str
    puntuacion: float
    etiquetas: List[str]  # tags descriptivos
    sla_horas: int        # tiempo máximo para resolver
    responsable: str      # área sugerida
    descripcion_prioridad: str


@dataclass
class ResultadoClasificación:
    clasificadas: List[VulnerabilidadClasificada]
    por_prioridad: Dict[str, List[VulnerabilidadClasificada]]
    resumen: Dict


# Reglas de clasificación por prioridad
REGLAS_PRIORIDAD = [
    {
        "prioridad": "P1",
        "descripcion": "CRÍTICA — Requiere acción inmediata",
        "condicion": lambda interp: interp.puntuacion_riesgo >= 8.0 or interp.nivel_riesgo == "CRÍTICO",
        "sla_horas": 4,
        "responsable": "Equipo de Respuesta a Incidentes (CSIRT)",
        "etiquetas": ["crítico", "urgente", "escalada-inmediata"]
    },
    {
        "prioridad": "P2",
        "descripcion": "ALTA — Resolución en 24 horas",
        "condicion": lambda interp: 6.0 <= interp.puntuacion_riesgo < 8.0 or interp.nivel_riesgo == "ALTO",
        "sla_horas": 24,
        "responsable": "Equipo de Seguridad Ofensiva",
        "etiquetas": ["alto-riesgo", "prioridad-alta", "monitoreo-continuo"]
    },
    {
        "prioridad": "P3",
        "descripcion": "MEDIA — Resolución en 72 horas",
        "condicion": lambda interp: 4.0 <= interp.puntuacion_riesgo < 6.0 or interp.nivel_riesgo == "MEDIO",
        "sla_horas": 72,
        "responsable": "Equipo de Operaciones de Seguridad (SOC)",
        "etiquetas": ["riesgo-moderado", "programar-remediación"]
    },
    {
        "prioridad": "P4",
        "descripcion": "BAJA / INFORMATIVA — Resolución en próximo ciclo",
        "condicion": lambda interp: interp.puntuacion_riesgo < 4.0,
        "sla_horas": 168,
        "responsable": "Equipo de Gestión de Vulnerabilidades",
        "etiquetas": ["bajo-riesgo", "próximo-ciclo", "informativo"]
    }
]


def clasificar(resultado_semantico: ResultadoSemántico,
               estructura: EstructuraSintáctica) -> ResultadoClasificación:
    """
    Fase 4: Clasificación basada en reglas.
    Asigna prioridad P1–P4 a cada vulnerabilidad interpretada.
    """
    clasificadas = []
    nodo_map = {n.id: n for n in estructura.nodos}

    for interp in resultado_semantico.interpretaciones:
        prioridad_asignada = None

        for regla in REGLAS_PRIORIDAD:
            if regla["condicion"](interp):
                prioridad_asignada = regla
                break

        if not prioridad_asignada:
            prioridad_asignada = REGLAS_PRIORIDAD[-1]  # fallback P4

        # Enriquecer etiquetas con información del nodo
        etiquetas = list(prioridad_asignada["etiquetas"])
        nodo = nodo_map.get(interp.nodo_id)
        if nodo:
            if nodo.identificador:
                etiquetas.append(nodo.identificador)
            if nodo.tipo != "GENÉRICA":
                etiquetas.append(f"tipo:{nodo.tipo.lower()}")

        vc = VulnerabilidadClasificada(
            nodo_id=interp.nodo_id,
            prioridad=prioridad_asignada["prioridad"],
            nivel_riesgo=interp.nivel_riesgo,
            puntuacion=interp.puntuacion_riesgo,
            etiquetas=etiquetas,
            sla_horas=prioridad_asignada["sla_horas"],
            responsable=prioridad_asignada["responsable"],
            descripcion_prioridad=prioridad_asignada["descripcion"]
        )
        clasificadas.append(vc)

    # Agrupar por prioridad
    por_prioridad = {"P1": [], "P2": [], "P3": [], "P4": []}
    for vc in clasificadas:
        por_prioridad[vc.prioridad].append(vc)

    resumen = {
        "total": len(clasificadas),
        "P1": len(por_prioridad["P1"]),
        "P2": len(por_prioridad["P2"]),
        "P3": len(por_prioridad["P3"]),
        "P4": len(por_prioridad["P4"]),
        "sla_minimo_horas": min((vc.sla_horas for vc in clasificadas), default=168)
    }

    return ResultadoClasificación(
        clasificadas=clasificadas,
        por_prioridad=por_prioridad,
        resumen=resumen
    )
