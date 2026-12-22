from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

from src.ldap_connector import ConectorLDAP, ad_timestamp_a_datetime


def test_timestamp_acepta_datetime_e_int():
    dt = datetime(2024, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    assert ad_timestamp_a_datetime(dt) == dt
    # 2024-01-01 00:00:00 UTC en FILETIME
    filetime = 133485408000000000
    convertido = ad_timestamp_a_datetime(filetime)
    assert convertido is not None
    assert convertido.tzinfo is not None
    assert ad_timestamp_a_datetime(0) is None


def _entrada(**kwargs):
    base = {
        "sAMAccountName": "jperez",
        "objectGUID": "guid-1",
        "userPrincipalName": "jperez@corp.local",
        "displayName": "Juan Perez",
        "userAccountControl": 512,
        "lastLogonTimestamp": 133485408000000000,
        "pwdLastSet": 0,
        "memberOf": ["CN=Admins. del dominio,CN=Users,DC=corp,DC=local"],
        "adminCount": 0,
        "servicePrincipalName": None,
        "distinguishedName": "CN=Juan Perez,CN=Users,DC=corp,DC=local",
    }
    base.update(kwargs)
    return {"type": "searchResEntry", "dn": base["distinguishedName"], "attributes": base}


@patch("src.ldap_connector.LDAP3_DISPONIBLE", True)
def test_ldap_grupo_privilegiado_espanol_y_pwdlastset_cero(monkeypatch):
    monkeypatch.setenv("LDAP_HOST", "dc.corp.local")
    monkeypatch.setenv("LDAP_USER", "auditor")
    monkeypatch.setenv("LDAP_PASSWORD", "secreto")
    monkeypatch.setenv("LDAP_BASE_DN", "DC=corp,DC=local")

    conn = MagicMock()
    conn.extend.standard.paged_search.side_effect = [
        iter([_entrada()]),
        iter([{
            "type": "searchResEntry",
            "attributes": {"cn": "Admins. del dominio"},
        }]),
    ]
    conn.unbind = MagicMock()

    with patch.object(ConectorLDAP, "_conectar", return_value=conn):
        usuarios, fallos = ConectorLDAP().obtener_usuarios()

    assert len(usuarios) == 1
    u = usuarios[0]
    assert u.privilegiado is True
    assert any(g.lower() == "admins. del dominio" for g in u.roles)
    assert u.password_cambio_obligatorio is True
    assert u.mfa_activo is None
    assert any(f.control == "mfa" for f in fallos)
    conn.unbind.assert_called()


def test_ldap_paged_search_fallido_no_trunca(monkeypatch):
    monkeypatch.setenv("LDAP_HOST", "dc.corp.local")
    monkeypatch.setenv("LDAP_USER", "auditor")
    monkeypatch.setenv("LDAP_PASSWORD", "secreto")
    monkeypatch.setenv("LDAP_BASE_DN", "DC=corp,DC=local")
    from ldap3.core.exceptions import LDAPException

    conn = MagicMock()
    conn.extend.standard.paged_search.side_effect = LDAPException("paged fail")
    conn.unbind = MagicMock()

    with patch.object(ConectorLDAP, "_conectar", return_value=conn):
        try:
            ConectorLDAP().obtener_usuarios()
        except RuntimeError as e:
            assert "paginada" in str(e)
        else:
            raise AssertionError("debía fallar la búsqueda paginada")
    conn.search.assert_not_called()
    conn.unbind.assert_called()


def test_ldap_no_expone_password_en_error(monkeypatch):
    monkeypatch.setenv("LDAP_HOST", "dc.corp.local")
    monkeypatch.setenv("LDAP_USER", "auditor")
    monkeypatch.setenv("LDAP_PASSWORD", "SuperSecreto123")
    monkeypatch.setenv("LDAP_BASE_DN", "DC=corp,DC=local")
    from ldap3.core.exceptions import LDAPBindError

    with patch.object(ConectorLDAP, "_conectar", side_effect=LDAPBindError("invalid")):
        try:
            ConectorLDAP().obtener_usuarios()
        except RuntimeError as e:
            assert "SuperSecreto123" not in str(e)
        else:
            raise AssertionError("debía fallar la autenticación")
