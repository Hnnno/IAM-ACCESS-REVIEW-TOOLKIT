"""
Entradas manuales para la auditoría IAM.

Este archivo se carga automáticamente al ejecutar main.py.
Editarlo para agregar usuarios, hallazgos o notas que no provienen
de los conectores automáticos (AWS/Azure/LDAP).
"""

from __future__ import annotations

import logging

# datetime/Severidad se importan para que los ejemplos comentados funcionen al descomentarlos.
from datetime import datetime, timedelta, timezone  # noqa: F401

from src.iam_analyzer import Hallazgo, Severidad, Usuario  # noqa: F401

logger = logging.getLogger(__name__)

# ── Usuarios adicionales ───────────────────────────────────────────────────────
# Cuentas que no aparecen en AWS/Azure/LDAP pero deben auditarse
# (ej: cuentas on-premise, contratistas, cuentas legacy)

USUARIOS_MANUALES: list[Usuario] = [
    # Ejemplo — descomentar y editar:
    # Usuario(
    #     id="ext_001",
    #     nombre="proveedor.externo",
    #     email="proveedor@empresa-externa.com",
    #     roles=["viewer"],
    #     mfa_activo=False,
    #     ultimo_acceso=datetime.now(timezone.utc) - timedelta(days=30),
    #     activo=True,
    #     notas_usuario="Contratista de proyecto X. Contrato vence 2026-06-30.",
    # ),
]


# ── Hallazgos manuales ─────────────────────────────────────────────────────────
# Riesgos identificados durante revisión manual que el análisis automático
# no puede detectar (ej: hallazgos de revisión de código, entrevistas, etc.)

HALLAZGOS_MANUALES: list[Hallazgo] = [
    # Ejemplo — descomentar y editar:
    # Hallazgo(
    #     severidad=Severidad.ALTA,
    #     categoria="REVISION_MANUAL",
    #     usuario_id="usr_003",
    #     descripcion="El usuario compartió credenciales con un tercero según reporte del helpdesk.",
    #     recomendacion="Revocar credenciales actuales y generar nuevas. Iniciar proceso disciplinario.",
    #     mitre_id="T1078",
    #     origen="manual",
    # ),
]


# ── Notas sobre usuarios ───────────────────────────────────────────────────────
# Se adjuntan a todos los hallazgos automáticos del usuario indicado.
# Útil para agregar contexto: "en proceso de offboarding", "bajo investigación", etc.

NOTAS: dict[str, str] = {
    # Ejemplo:
    # "usr_002": "Usuario en proceso de offboarding. Acceso debe revocarse antes del 2026-05-01.",
    # "usr_004": "Cuenta de CI/CD en migración. No desactivar hasta completar pipeline.",
}


def _ids_cargados(analizador) -> set[str]:
    return {usuario.id for usuario in analizador.usuarios}


def aplicar_entradas(analizador) -> None:
    """Integra usuarios y hallazgos manuales en el analizador."""
    ids = _ids_cargados(analizador)
    for usuario in USUARIOS_MANUALES:
        if usuario.id in ids:
            logger.warning(
                "Usuario manual con id duplicado '%s': ya hay un usuario cargado con ese id. "
                "Se agrega de todos modos y puede duplicar hallazgos.",
                usuario.id,
            )
        analizador.agregar_usuario_manual(usuario)
        ids.add(usuario.id)
    for hallazgo in HALLAZGOS_MANUALES:
        if hallazgo.usuario_id not in ids:
            logger.warning(
                "Hallazgo manual referencia usuario_id inexistente '%s'. "
                "Se registra de todos modos.",
                hallazgo.usuario_id,
            )
        analizador.agregar_hallazgo_manual(hallazgo)


def aplicar_notas(analizador) -> None:
    ids = _ids_cargados(analizador)
    for usuario_id, nota in NOTAS.items():
        if usuario_id not in ids:
            logger.warning(
                "Nota para usuario_id inexistente '%s' entre los usuarios cargados.",
                usuario_id,
            )
        analizador.agregar_nota(usuario_id, nota)
        if not any(h.usuario_id == usuario_id for h in analizador.hallazgos):
            logger.warning(
                "La nota para '%s' no se adjuntó a ningún hallazgo.",
                usuario_id,
            )
