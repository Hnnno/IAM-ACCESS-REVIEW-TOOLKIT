from __future__ import annotations

import pytest
from src.alertas import ClienteSlack, ClienteTeams, validar_webhook_url
from src.iam_analyzer import AnalizadorIAM, Hallazgo, Severidad

from tests.conftest import usuario_base


def test_webhook_exige_https_y_host_permitido():
    validar_webhook_url("https://hooks.slack.com/services/T/B/X", "slack")
    validar_webhook_url("https://prod-12.westus.logic.azure.com/workflows/abc", "teams")
    with pytest.raises(ValueError, match="HTTPS"):
        validar_webhook_url("http://hooks.slack.com/services/T/B/X", "slack")
    with pytest.raises(ValueError, match="no permitido"):
        validar_webhook_url("https://evil.example/webhook", "slack")
    with pytest.raises(ValueError, match="no permitido"):
        validar_webhook_url("https://evil.example/webhook", "teams")


def _analizador_muchos(n: int) -> AnalizadorIAM:
    analizador = AnalizadorIAM([usuario_base()])
    for i in range(n):
        analizador.hallazgos.append(Hallazgo(
            severidad=Severidad.CRITICA,
            categoria="MFA",
            usuario_id="u1",
            descripcion=f"h{i}",
            recomendacion="fix",
        ))
    return analizador


def test_slack_divide_en_lotes_de_50_bloques():
    cliente = ClienteSlack.__new__(ClienteSlack)
    cliente.webhook_url = "https://hooks.slack.com/services/T/B/X"
    payloads = []

    def fake_post(payload):
        payloads.append(payload)
        return True

    cliente._post = fake_post
    assert cliente.enviar(_analizador_muchos(60)) is True
    assert len(payloads) >= 2
    assert all(len(p["blocks"]) <= 50 for p in payloads)


def test_teams_usa_adaptive_card():
    cliente = ClienteTeams.__new__(ClienteTeams)
    cliente.webhook_url = "https://outlook.office.com/webhook/xxx"
    capturado = {}

    def fake_post(payload):
        capturado.update(payload)
        return True

    cliente._post = fake_post
    analizador = _analizador_muchos(1)
    assert cliente.enviar(analizador) is True
    assert capturado["type"] == "message"
    assert capturado["attachments"][0]["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert capturado["attachments"][0]["content"]["type"] == "AdaptiveCard"


def test_slack_constructor_valida_url():
    with pytest.raises(ValueError):
        ClienteSlack("https://example.com/hook")


def test_teams_divide_hallazgos_grandes():
    cliente = ClienteTeams.__new__(ClienteTeams)
    cliente.webhook_url = "https://outlook.office.com/webhook/xxx"
    payloads = []

    def fake_post(payload):
        payloads.append(payload)
        return True

    cliente._post = fake_post
    assert cliente.enviar(_analizador_muchos(25)) is True
    assert len(payloads) >= 2
