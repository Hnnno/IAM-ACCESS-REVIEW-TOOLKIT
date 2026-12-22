from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
import requests
from src.azure_connector import ConectorAzureAD


def test_azure_exige_variables_de_entorno(monkeypatch):
    monkeypatch.delenv("AZURE_TENANT_ID", raising=False)
    monkeypatch.delenv("AZURE_CLIENT_ID", raising=False)
    monkeypatch.delenv("AZURE_CLIENT_SECRET", raising=False)
    with pytest.raises(RuntimeError, match="AZURE_TENANT_ID"):
        ConectorAzureAD()


def _conector_sin_auth() -> ConectorAzureAD:
    c = ConectorAzureAD.__new__(ConectorAzureAD)
    c.tenant_id = "t"
    c._token = "tok"
    c._headers = {"Authorization": "Bearer tok"}
    return c


def test_obtener_usuarios_devuelve_tupla_y_sign_in_ausente():
    c = _conector_sin_auth()
    user = {
        "id": "uid-1",
        "displayName": "Ana",
        "userPrincipalName": "ana@corp.com",
        "accountEnabled": True,
    }

    def fake_paginar(url, params=None):
        if url.endswith("/users"):
            return [user]
        if url.endswith("/directoryRoles"):
            return [{"id": "r1", "displayName": "Global Administrator"}]
        if "/directoryRoles/" in url:
            return [{"id": "uid-1"}]
        if url.endswith("/authentication/methods"):
            return [{"@odata.type": "#microsoft.graph.windowsHelloForBusinessAuthenticationMethod"}]
        if url.endswith("/memberOf"):
            return [{"displayName": "Ops"}]
        return []

    c._paginar = fake_paginar
    usuarios, fallos = c.obtener_usuarios()
    assert isinstance(usuarios, list)
    assert isinstance(fallos, list)
    assert usuarios[0].mfa_activo is True
    assert usuarios[0].privilegiado is True
    assert "Global Administrator" in usuarios[0].roles
    assert usuarios[0].ultimo_acceso_auditable is False
    assert any(f.control == "signInActivity" for f in fallos)


def test_mfa_no_cuenta_tap_ni_email():
    c = _conector_sin_auth()
    c._paginar = lambda url, params=None: [
        {"@odata.type": "#microsoft.graph.temporaryAccessPassAuthenticationMethod"},
        {"@odata.type": "#microsoft.graph.emailAuthenticationMethod"},
        {"@odata.type": "#microsoft.graph.passwordAuthenticationMethod"},
    ]
    mfa, fallo = c._tiene_mfa("uid")
    assert mfa is False
    assert fallo is None


def test_sign_in_5xx_no_degrada_control():
    c = _conector_sin_auth()
    resp = requests.Response()
    resp.status_code = 503
    error = requests.HTTPError("unavailable", response=resp)

    def boom(url, params=None):
        raise error

    c._paginar = boom
    with pytest.raises(requests.HTTPError):
        c.obtener_usuarios()


def test_mfa_reconoce_software_oath():
    c = _conector_sin_auth()
    c._paginar = lambda url, params=None: [
        {"@odata.type": "#microsoft.graph.softwareOathAuthenticationMethod"}
    ]
    mfa, fallo = c._tiene_mfa("uid")
    assert mfa is True
    assert fallo is None


def test_mfa_error_devuelve_none():
    c = _conector_sin_auth()

    def boom(url, params=None):
        raise requests.HTTPError("nope")

    c._paginar = boom
    mfa, fallo = c._tiene_mfa("uid")
    assert mfa is None
    assert fallo is not None
    assert fallo.control == "mfa"


def test_paginacion_y_reintento_429():
    c = _conector_sin_auth()
    respuestas = []

    r429 = MagicMock()
    r429.status_code = 429
    r429.headers = {"Retry-After": "0"}

    r1 = MagicMock()
    r1.status_code = 200
    r1.json.return_value = {
        "value": [{"id": "1"}],
        "@odata.nextLink": "https://graph.microsoft.com/v1.0/next",
    }
    r1.raise_for_status = MagicMock()

    r2 = MagicMock()
    r2.status_code = 200
    r2.json.return_value = {"value": [{"id": "2"}]}
    r2.raise_for_status = MagicMock()

    respuestas.extend([r429, r1, r2])

    with patch("src.azure_connector.requests.get", side_effect=respuestas) as get, \
            patch("src.azure_connector.time.sleep"):
        datos = c._paginar("https://graph.microsoft.com/v1.0/users")
    assert [d["id"] for d in datos] == ["1", "2"]
    assert get.call_count == 3
