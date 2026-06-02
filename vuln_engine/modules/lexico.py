"""
Módulo 1: Análisis Léxico
Identifica términos clave en reportes de vulnerabilidades.
"""

import re
from dataclasses import dataclass, field
from typing import List, Dict


# Diccionario de tokens léxicos del dominio de ciberseguridad
TERMINOS_VULNERABILIDAD = {
    "CVE", "CVSS", "exploit", "payload", "RCE", "XSS", "SQLi", "CSRF",
    "buffer overflow", "injection", "escalation", "privilege", "zero-day",
    "backdoor", "ransomware", "malware", "phishing", "brute force",
    "denial of service", "DoS", "DDoS", "man-in-the-middle", "MITM",
    "vulnerabilidad", "vulnerability", "falla", "brecha", "exposición",
    "parche", "patch", "remediación", "mitigación"
}

TERMINOS_SEVERIDAD = {
    "crítico": 4, "critical": 4,
    "alto": 3, "high": 3,
    "medio": 2, "medium": 2, "moderate": 2,
    "bajo": 1, "low": 1,
    "informativo": 0, "informational": 0, "info": 0
}

TERMINOS_ACCION = {
    "actualizar", "parchear", "deshabilitar", "bloquear", "restringir",
    "aislar", "monitorear", "revisar", "eliminar", "reemplazar",
    "update", "patch", "disable", "block", "restrict", "isolate",
    "monitor", "review", "remove", "replace"
}

PATRON_CVE = re.compile(r'CVE-\d{4}-\d{4,7}', re.IGNORECASE)
PATRON_IP = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
PATRON_PUERTO = re.compile(r'\bpuerto\s*:?\s*(\d+)\b|\bport\s*:?\s*(\d+)\b', re.IGNORECASE)
PATRON_VERSION = re.compile(r'\bv\d+\.\d+(?:\.\d+)*\b|\bversión\s+\d+(?:\.\d+)*\b', re.IGNORECASE)


@dataclass
class TokenLéxico:
    tipo: str          # VULNERABILIDAD, SEVERIDAD, ACCION, CVE, IP, PUERTO, VERSION, TEXTO
    valor: str
    posicion: int
    metadato: dict = field(default_factory=dict)


@dataclass
class ResultadoLéxico:
    tokens: List[TokenLéxico]
    terminos_vulnerabilidad: List[str]
    terminos_severidad: Dict[str, int]
    terminos_accion: List[str]
    cves: List[str]
    ips: List[str]
    puertos: List[str]
    versiones: List[str]
    resumen: Dict


def analizar_lexico(texto: str) -> ResultadoLéxico:
    """
    Fase 1: Análisis léxico del reporte de vulnerabilidades.
    Tokeniza e identifica todos los términos clave del dominio.
    """
    tokens = []
    texto_lower = texto.lower()

    # Extraer CVEs
    cves = PATRON_CVE.findall(texto)
    for m in PATRON_CVE.finditer(texto):
        tokens.append(TokenLéxico("CVE", m.group(), m.start()))

    # Extraer IPs
    ips = PATRON_IP.findall(texto)
    for m in PATRON_IP.finditer(texto):
        tokens.append(TokenLéxico("IP", m.group(), m.start()))

    # Extraer puertos
    puertos_raw = PATRON_PUERTO.findall(texto)
    puertos = [p[0] or p[1] for p in puertos_raw]
    for m in PATRON_PUERTO.finditer(texto):
        tokens.append(TokenLéxico("PUERTO", m.group(), m.start()))

    # Extraer versiones
    versiones = PATRON_VERSION.findall(texto)
    for m in PATRON_VERSION.finditer(texto):
        tokens.append(TokenLéxico("VERSION", m.group(), m.start()))

    # Identificar términos de vulnerabilidad
    terminos_vuln_encontrados = []
    for termino in TERMINOS_VULNERABILIDAD:
        if termino.lower() in texto_lower:
            terminos_vuln_encontrados.append(termino)
            idx = texto_lower.find(termino.lower())
            tokens.append(TokenLéxico("VULNERABILIDAD", termino, idx))

    # Identificar severidad
    severidad_encontrada = {}
    for termino, nivel in TERMINOS_SEVERIDAD.items():
        if termino in texto_lower:
            severidad_encontrada[termino] = nivel

    # Identificar acciones
    acciones_encontradas = []
    for termino in TERMINOS_ACCION:
        if termino in texto_lower:
            acciones_encontradas.append(termino)
            idx = texto_lower.find(termino)
            tokens.append(TokenLéxico("ACCION", termino, idx))

    # Ordenar tokens por posición
    tokens.sort(key=lambda t: t.posicion)

    resumen = {
        "total_tokens": len(tokens),
        "tipos": {
            "CVE": len(cves),
            "IP": len(ips),
            "VULNERABILIDAD": len(terminos_vuln_encontrados),
            "ACCION": len(acciones_encontradas),
            "SEVERIDAD": len(severidad_encontrada),
        }
    }

    return ResultadoLéxico(
        tokens=tokens,
        terminos_vulnerabilidad=terminos_vuln_encontrados,
        terminos_severidad=severidad_encontrada,
        terminos_accion=acciones_encontradas,
        cves=list(set(cves)),
        ips=list(set(ips)),
        puertos=list(set(puertos)),
        versiones=list(set(versiones)),
        resumen=resumen
    )
