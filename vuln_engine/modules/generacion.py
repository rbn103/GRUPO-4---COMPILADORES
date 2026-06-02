"""
Módulo 5: Generación de Resultados y Acciones Automatizadas de Mitigación
Produce el reporte final y las acciones automatizadas.
"""

import json
from datetime import datetime
from dataclasses import dataclass, field
from typing import List, Dict
from .clasificacion import ResultadoClasificación, VulnerabilidadClasificada
from .semantico import ResultadoSemántico
from .sintactico import EstructuraSintáctica
from .lexico import ResultadoLéxico


# Plantillas de acciones automatizadas por prioridad y tipo
ACCIONES_AUTOMATIZADAS = {
    "P1": [
        {"accion": "BLOQUEAR_IP",          "descripcion": "Bloquear IPs comprometidas en firewall perimetral"},
        {"accion": "AISLAR_HOST",           "descripcion": "Aislar hosts afectados de la red corporativa"},
        {"accion": "NOTIFICAR_CSIRT",       "descripcion": "Notificar al equipo CSIRT para respuesta de emergencia"},
        {"accion": "CREAR_TICKET_P1",       "descripcion": "Crear ticket crítico en sistema de gestión (SLA: 4h)"},
        {"accion": "SNAPSHOT_FORENSE",      "descripcion": "Tomar snapshot forense del sistema comprometido"},
        {"accion": "REVOCAR_CREDENCIALES",  "descripcion": "Revocar credenciales asociadas a sistemas afectados"},
    ],
    "P2": [
        {"accion": "APLICAR_PARCHE",        "descripcion": "Aplicar parche de seguridad disponible en sistemas afectados"},
        {"accion": "ACTUALIZAR_REGLAS_IDS", "descripcion": "Actualizar reglas del IDS/IPS para detectar el vector"},
        {"accion": "NOTIFICAR_SEGURIDAD",   "descripcion": "Notificar al equipo de seguridad (SLA: 24h)"},
        {"accion": "CREAR_TICKET_P2",       "descripcion": "Crear ticket de alta prioridad en el sistema de gestión"},
        {"accion": "MONITOREO_EXTENDIDO",   "descripcion": "Activar monitoreo extendido en los sistemas afectados"},
    ],
    "P3": [
        {"accion": "PROGRAMAR_PARCHE",      "descripcion": "Programar aplicación de parche en próxima ventana de mantenimiento"},
        {"accion": "CREAR_TICKET_P3",       "descripcion": "Crear ticket de prioridad media (SLA: 72h)"},
        {"accion": "REVISAR_CONFIGURACION", "descripcion": "Revisar y endurecer configuración de los sistemas afectados"},
        {"accion": "DOCUMENTAR_VECTOR",     "descripcion": "Documentar el vector de ataque para actualizar runbooks"},
    ],
    "P4": [
        {"accion": "REGISTRAR_HALLAZGO",    "descripcion": "Registrar hallazgo en base de conocimiento de seguridad"},
        {"accion": "CREAR_TICKET_P4",       "descripcion": "Crear ticket informativo para próximo ciclo de revisión"},
        {"accion": "ACTUALIZAR_INVENTARIO", "descripcion": "Actualizar inventario de activos con la información encontrada"},
    ]
}


@dataclass
class AcciónMitigación:
    id_accion: str
    nodo_id: str
    prioridad: str
    accion: str
    descripcion: str
    estado: str = "PENDIENTE"
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    metadata: Dict = field(default_factory=dict)


@dataclass
class ReporteFinal:
    id_reporte: str
    timestamp: str
    texto_original: str
    resumen_ejecutivo: Dict
    acciones: List[AcciónMitigación]
    pipeline_completo: Dict   # resultados de todas las fases
    metricas: Dict


def generar_resultados(
    texto_original: str,
    resultado_lexico: ResultadoLéxico,
    estructura: EstructuraSintáctica,
    resultado_semantico: ResultadoSemántico,
    resultado_clasificacion: ResultadoClasificación
) -> ReporteFinal:
    """
    Fase 5: Generación de resultados y acciones automatizadas de mitigación.
    Consolida todo el pipeline y produce el reporte ejecutable.
    """
    timestamp = datetime.now().isoformat()
    id_reporte = f"RPT-{datetime.now().strftime('%Y%m%d%H%M%S')}"

    # Generar acciones automatizadas
    acciones = []
    accion_counter = 1

    for vc in resultado_clasificacion.clasificadas:
        plantillas = ACCIONES_AUTOMATIZADAS.get(vc.prioridad, ACCIONES_AUTOMATIZADAS["P4"])
        for plantilla in plantillas:
            accion = AcciónMitigación(
                id_accion=f"ACT-{accion_counter:04d}",
                nodo_id=vc.nodo_id,
                prioridad=vc.prioridad,
                accion=plantilla["accion"],
                descripcion=plantilla["descripcion"],
                estado="PENDIENTE",
                timestamp=timestamp,
                metadata={"sla_horas": vc.sla_horas, "responsable": vc.responsable}
            )
            acciones.append(accion)
            accion_counter += 1

    # Resumen ejecutivo
    resumen_ejecutivo = {
        "id_reporte": id_reporte,
        "timestamp": timestamp,
        "nivel_riesgo_global": resultado_semantico.nivel_global,
        "score_global": resultado_semantico.riesgo_global,
        "total_vulnerabilidades": resultado_clasificacion.resumen["total"],
        "distribucion_prioridad": {
            "P1_críticas": resultado_clasificacion.resumen["P1"],
            "P2_altas":    resultado_clasificacion.resumen["P2"],
            "P3_medias":   resultado_clasificacion.resumen["P3"],
            "P4_bajas":    resultado_clasificacion.resumen["P4"],
        },
        "total_acciones_generadas": len(acciones),
        "sla_mas_urgente_horas": resultado_clasificacion.resumen["sla_minimo_horas"],
        "tokens_identificados": resultado_lexico.resumen["total_tokens"],
        "cves_detectados": resultado_lexico.cves,
        "ips_afectadas": resultado_lexico.ips,
    }

    # Pipeline completo serializable
    pipeline_completo = {
        "fase_1_lexico": {
            "tokens_total": resultado_lexico.resumen["total_tokens"],
            "tipos": resultado_lexico.resumen["tipos"],
            "cves": resultado_lexico.cves,
            "ips": resultado_lexico.ips,
            "puertos": resultado_lexico.puertos,
            "versiones": resultado_lexico.versiones,
            "terminos_vulnerabilidad": resultado_lexico.terminos_vulnerabilidad,
            "terminos_accion": resultado_lexico.terminos_accion,
            "severidades_detectadas": resultado_lexico.terminos_severidad,
        },
        "fase_2_sintactico": estructura.estadisticas,
        "fase_3_semantico": resultado_semantico.resumen_semantico,
        "fase_4_clasificacion": resultado_clasificacion.resumen,
        "fase_5_acciones": {
            "total": len(acciones),
            "por_prioridad": {
                p: sum(1 for a in acciones if a.prioridad == p)
                for p in ["P1", "P2", "P3", "P4"]
            }
        }
    }

    metricas = {
        "eficiencia_deteccion": min(round(resultado_lexico.resumen["total_tokens"] / max(len(texto_original.split()), 1) * 100, 1), 100),
        "cobertura_acciones": len(acciones),
        "latencia_defensiva": "REDUCIDA" if resultado_clasificacion.resumen["P1"] > 0 else "NORMAL",
        "automatizacion_aplicada": True
    }

    return ReporteFinal(
        id_reporte=id_reporte,
        timestamp=timestamp,
        texto_original=texto_original,
        resumen_ejecutivo=resumen_ejecutivo,
        acciones=acciones,
        pipeline_completo=pipeline_completo,
        metricas=metricas
    )


def reporte_a_dict(reporte: ReporteFinal) -> dict:
    """Convierte el ReporteFinal a dict serializable para JSON."""
    return {
        "id_reporte": reporte.id_reporte,
        "timestamp": reporte.timestamp,
        "resumen_ejecutivo": reporte.resumen_ejecutivo,
        "acciones": [
            {
                "id": a.id_accion,
                "nodo_id": a.nodo_id,
                "prioridad": a.prioridad,
                "accion": a.accion,
                "descripcion": a.descripcion,
                "estado": a.estado,
                "metadata": a.metadata
            }
            for a in reporte.acciones
        ],
        "pipeline": reporte.pipeline_completo,
        "metricas": reporte.metricas
    }
