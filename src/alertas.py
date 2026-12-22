"""
Envío de alertas a Slack y Microsoft Teams via webhooks.
Requiere: pip install requests

Configuración:
  Variables de entorno (desarrollo):
    SLACK_WEBHOOK_URL
    TEAMS_WEBHOOK_URL

  O bien, pasar las URLs directamente al instanciar cada cliente.
"""

from __future__ import annotations

import logging
import os
from typing import Optional
from urllib.parse import urlparse

import requests

from src.iam_analyzer import AnalizadorIAM, Hallazgo, Severidad

logger = logging.getLogger(__name__)

# Solo se notifican hallazgos de estas severidades por defecto
SEVERIDADES_NOTIFICABLES = {Severidad.CRITICA, Severidad.ALTA}

SLACK_MAX_BLOCKS = 50
TEAMS_MAX_HALLAZGOS = 20

_HOSTS_SLACK = {
    "hooks.slack.com",
    "hooks.slack-gov.com",
}
_HOSTS_TEAMS_EXACTOS = {
    "outlook.office.com",
    "outlook.office365.com",
}
_SUFIJOS_TEAMS = (
    ".webhook.office.com",
    ".logic.azure.com",
    ".logic.azure.us",
    ".logic.azure.cn",
)

_EMOJIS = {
    Severidad.CRITICA: "🔴",
    Severidad.ALTA:    "🟠",
    Severidad.MEDIA:   "🟡",
    Severidad.BAJA:    "🔵",
}

_COLORES_HEX = {
    Severidad.CRITICA: "C0392B",
    Severidad.ALTA:    "E67E22",
    Severidad.MEDIA:   "F1C40F",
    Severidad.BAJA:    "95A5A6",
}


def validar_webhook_url(url: str, destino: str) -> str:
    """Valida que la URL sea HTTPS y pertenezca a un host permitido."""
    if not url:
        raise ValueError("La URL del webhook está vacía.")
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError("El webhook debe usar HTTPS.")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("La URL del webhook no tiene host.")

    if destino == "slack":
        if host not in _HOSTS_SLACK:
            raise ValueError(f"Host de webhook Slack no permitido: {host}")
    elif destino == "teams":
        permitido = host in _HOSTS_TEAMS_EXACTOS or any(
            host.endswith(sufijo) for sufijo in _SUFIJOS_TEAMS
        )
        if not permitido:
            raise ValueError(f"Host de webhook Teams no permitido: {host}")
    else:
        raise ValueError(f"Destino de webhook desconocido: {destino}")
    return url


def _filtrar(hallazgos: list[Hallazgo], severidades: set[Severidad]) -> list[Hallazgo]:
    return [h for h in hallazgos if h.severidad in severidades]


# ── Slack ──────────────────────────────────────────────────────────────────────

class ClienteSlack:

    def __init__(self, webhook_url: Optional[str] = None):
        url = webhook_url or os.environ.get("SLACK_WEBHOOK_URL")
        if not url:
            raise ValueError(
                "Webhook de Slack no configurado. "
                "Define SLACK_WEBHOOK_URL o pásalo al constructor."
            )
        self.webhook_url = validar_webhook_url(url, "slack")

    def enviar(
        self,
        analizador: AnalizadorIAM,
        severidades: set[Severidad] = SEVERIDADES_NOTIFICABLES,
    ) -> bool:
        resumen = analizador.resumen()
        hallazgos = _filtrar(analizador.hallazgos, severidades)

        if not hallazgos:
            logger.info("Slack: sin hallazgos para notificar en las severidades configuradas.")
            return True

        cabecera = [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": "🛡️ IAM Access Review — Hallazgos"},
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Usuarios auditados:*\n{resumen['usuarios_activos']}"},
                    {"type": "mrkdwn", "text": f"*Hallazgos totales:*\n{resumen['total_hallazgos']}"},
                    {"type": "mrkdwn", "text": f"*🔴 Críticos:*\n{resumen['por_severidad'].get('CRÍTICA', 0)}"},
                    {"type": "mrkdwn", "text": f"*🟠 Altos:*\n{resumen['por_severidad'].get('ALTA', 0)}"},
                ],
            },
            {"type": "divider"},
        ]

        bloques_hallazgo = []
        for h in hallazgos:
            emoji = _EMOJIS[h.severidad]
            mitre = f"  `{h.mitre_id}`" if h.mitre_id else ""
            bloques_hallazgo.append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"{emoji} *[{h.severidad.value}]* {h.categoria.replace('_', ' ')}\n"
                        f"• *Usuario:* `{h.usuario_id}`\n"
                        f"• {h.descripcion}\n"
                        f"• _{h.recomendacion}_{mitre}"
                    ),
                },
            })

        ok = True
        primero = True
        indice = 0
        while indice < len(bloques_hallazgo) or primero:
            bloques = list(cabecera) if primero else [{
                "type": "header",
                "text": {"type": "plain_text", "text": "🛡️ IAM Access Review — continuación"},
            }]
            capacidad = SLACK_MAX_BLOCKS - len(bloques)
            lote = bloques_hallazgo[indice:indice + capacidad]
            bloques.extend(lote)
            if not self._post({"blocks": bloques}):
                ok = False
            indice += len(lote)
            primero = False
            if not lote and not bloques_hallazgo:
                break
        return ok

    def _post(self, payload: dict) -> bool:
        try:
            resp = requests.post(self.webhook_url, json=payload, timeout=10)
            resp.raise_for_status()
            logger.info("Slack: alerta enviada correctamente.")
            return True
        except requests.RequestException as e:
            logger.error("Slack: error al enviar alerta: %s", e)
            return False


# ── Microsoft Teams ────────────────────────────────────────────────────────────

class ClienteTeams:

    def __init__(self, webhook_url: Optional[str] = None):
        url = webhook_url or os.environ.get("TEAMS_WEBHOOK_URL")
        if not url:
            raise ValueError(
                "Webhook de Teams no configurado. "
                "Define TEAMS_WEBHOOK_URL o pásalo al constructor."
            )
        self.webhook_url = validar_webhook_url(url, "teams")

    def enviar(
        self,
        analizador: AnalizadorIAM,
        severidades: set[Severidad] = SEVERIDADES_NOTIFICABLES,
    ) -> bool:
        resumen = analizador.resumen()
        hallazgos = _filtrar(analizador.hallazgos, severidades)

        if not hallazgos:
            logger.info("Teams: sin hallazgos para notificar en las severidades configuradas.")
            return True

        cabecera = [
            {
                "type": "TextBlock",
                "text": "IAM Access Review — Hallazgos",
                "weight": "Bolder",
                "size": "Medium",
            },
            {
                "type": "FactSet",
                "facts": [
                    {"title": "Usuarios auditados", "value": str(resumen["usuarios_activos"])},
                    {"title": "Hallazgos totales",  "value": str(resumen["total_hallazgos"])},
                    {"title": "Críticos", "value": str(resumen["por_severidad"].get("CRÍTICA", 0))},
                    {"title": "Altos",    "value": str(resumen["por_severidad"].get("ALTA", 0))},
                ],
            },
        ]

        bloques_hallazgo = []
        for h in hallazgos:
            emoji = _EMOJIS[h.severidad]
            mitre = f" · {h.mitre_id}" if h.mitre_id else ""
            bloques_hallazgo.append({
                "type": "TextBlock",
                "text": (
                    f"{emoji} **[{h.severidad.value}]** {h.categoria.replace('_', ' ')} "
                    f"— `{h.usuario_id}`{mitre}\n\n{h.descripcion}\n\n_{h.recomendacion}_"
                ),
                "wrap": True,
            })

        severidad_max = min(hallazgos, key=lambda h: list(Severidad).index(h.severidad)).severidad
        ok = True
        for inicio in range(0, len(bloques_hallazgo), TEAMS_MAX_HALLAZGOS):
            lote = bloques_hallazgo[inicio:inicio + TEAMS_MAX_HALLAZGOS]
            titulo = cabecera if inicio == 0 else [{
                "type": "TextBlock",
                "text": "IAM Access Review — continuación",
                "weight": "Bolder",
                "size": "Medium",
            }]
            payload = {
                "type": "message",
                "attachments": [
                    {
                        "contentType": "application/vnd.microsoft.card.adaptive",
                        "contentUrl": None,
                        "content": {
                            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                            "type": "AdaptiveCard",
                            "version": "1.4",
                            "msteams": {"width": "Full"},
                            "body": titulo + lote,
                        },
                    }
                ],
                "themeColor": _COLORES_HEX[severidad_max],
            }
            if not self._post(payload):
                ok = False
        return ok

    def _post(self, payload: dict) -> bool:
        try:
            resp = requests.post(self.webhook_url, json=payload, timeout=10)
            resp.raise_for_status()
            logger.info("Teams: alerta enviada correctamente.")
            return True
        except requests.RequestException as e:
            logger.error("Teams: error al enviar alerta: %s", e)
            return False
