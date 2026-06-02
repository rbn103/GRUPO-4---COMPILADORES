"""
Módulo 2: Análisis Sintáctico
Estructura la información extraída en formatos organizados (JSON, tabla, árbol).
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional
from .lexico import ResultadoLéxico


@dataclass
class NodoVulnerabilidad:
    """Unidad estructural mínima de una vulnerabilidad detectada."""
    id: str
    tipo: str                  # "CVE", "GENÉRICA", "RED", "APLICACIÓN"
    identificador: Optional[str]  # CVE-XXXX o None
    afectados: List[str]       # IPs o sistemas afectados
    puertos: List[str]
    versiones: List[str]
    terminos_clave: List[str]
    acciones_propuestas: List[str]
    severidad_raw: Dict[str, int]  # severidades mencionadas en texto


@dataclass
class EstructuraSintáctica:
    """Resultado de la fase sintáctica: grafo estructurado de vulnerabilidades."""
    nodos: List[NodoVulnerabilidad]
    formatos: Dict              # JSON, tabla plana, árbol
    estadisticas: Dict


def _inferir_tipo(cve: Optional[str], terminos: List[str], ips: List[str]) -> str:
    terminos_lower = [t.lower() for t in terminos]
    if cve:
        return "CVE"
    if any(t in terminos_lower for t in ["xss", "sqli", "csrf", "injection", "rce"]):
        return "APLICACIÓN"
    if ips:
        return "RED"
    return "GENÉRICA"


def analizar_sintactico(resultado_lexico: ResultadoLéxico, texto_original: str = "") -> EstructuraSintáctica:
    """
    Fase 2: Análisis sintáctico.
    Construye estructuras organizadas a partir de los tokens léxicos.
    """
    nodos = []

    # Estrategia: un nodo por CVE encontrado
    for i, cve in enumerate(resultado_lexico.cves):
        nodo = NodoVulnerabilidad(
            id=f"VULN-CVE-{i+1:03d}",
            tipo="CVE",
            identificador=cve,
            afectados=resultado_lexico.ips,
            puertos=resultado_lexico.puertos,
            versiones=resultado_lexico.versiones,
            terminos_clave=resultado_lexico.terminos_vulnerabilidad,
            acciones_propuestas=resultado_lexico.terminos_accion,
            severidad_raw=resultado_lexico.terminos_severidad
        )
        nodos.append(nodo)

    # Si hay vulnerabilidades sin CVE pero con términos clave
    if not resultado_lexico.cves and resultado_lexico.terminos_vulnerabilidad:
        nodo = NodoVulnerabilidad(
            id="VULN-GEN-001",
            tipo=_inferir_tipo(None, resultado_lexico.terminos_vulnerabilidad, resultado_lexico.ips),
            identificador=None,
            afectados=resultado_lexico.ips,
            puertos=resultado_lexico.puertos,
            versiones=resultado_lexico.versiones,
            terminos_clave=resultado_lexico.terminos_vulnerabilidad,
            acciones_propuestas=resultado_lexico.terminos_accion,
            severidad_raw=resultado_lexico.terminos_severidad
        )
        nodos.append(nodo)

    # Si no hay nada estructurado pero hay tokens de algún tipo
    if not nodos and resultado_lexico.resumen["total_tokens"] > 0:
        nodo = NodoVulnerabilidad(
            id="VULN-UNK-001",
            tipo="DESCONOCIDA",
            identificador=None,
            afectados=resultado_lexico.ips or ["No especificado"],
            puertos=resultado_lexico.puertos,
            versiones=resultado_lexico.versiones,
            terminos_clave=resultado_lexico.terminos_vulnerabilidad,
            acciones_propuestas=resultado_lexico.terminos_accion,
            severidad_raw=resultado_lexico.terminos_severidad
        )
        nodos.append(nodo)

    # Construir formatos organizados
    formato_json = [
        {
            "id": n.id,
            "tipo": n.tipo,
            "identificador": n.identificador,
            "afectados": n.afectados,
            "puertos": n.puertos,
            "versiones": n.versiones,
            "terminos_clave": n.terminos_clave,
            "acciones_propuestas": n.acciones_propuestas,
            "severidades_detectadas": n.severidad_raw
        }
        for n in nodos
    ]

    formato_tabla = {
        "columnas": ["ID", "Tipo", "CVE/ID", "Sistemas Afectados", "Puertos", "Términos Clave", "Acciones"],
        "filas": [
            [
                n.id,
                n.tipo,
                n.identificador or "N/A",
                ", ".join(n.afectados) if n.afectados else "N/A",
                ", ".join(n.puertos) if n.puertos else "N/A",
                ", ".join(n.terminos_clave[:3]) if n.terminos_clave else "N/A",
                ", ".join(n.acciones_propuestas[:2]) if n.acciones_propuestas else "N/A"
            ]
            for n in nodos
        ]
    }

    estadisticas = {
        "total_nodos": len(nodos),
        "por_tipo": {},
        "con_ip": sum(1 for n in nodos if n.afectados),
        "con_acciones": sum(1 for n in nodos if n.acciones_propuestas)
    }
    for n in nodos:
        estadisticas["por_tipo"][n.tipo] = estadisticas["por_tipo"].get(n.tipo, 0) + 1

    return EstructuraSintáctica(
        nodos=nodos,
        formatos={"json": formato_json, "tabla": formato_tabla},
        estadisticas=estadisticas
    )
