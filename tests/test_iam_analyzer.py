from __future__ import annotations

from datetime import timedelta

from src.iam_analyzer import AnalizadorIAM, Severidad, ahora_utc

from tests.conftest import key_base, usuario_base


def _categorias(analizador: AnalizadorIAM) -> set[str]:
    return {h.categoria for h in analizador.hallazgos}


def test_mfa_none_no_genera_falso_positivo():
    usuario = usuario_base(mfa_activo=None, roles=["admin"])
    analizador = AnalizadorIAM([usuario])
    analizador.ejecutar_auditoria()
    assert "MFA" not in _categorias(analizador)


def test_admin_sin_mfa_es_critica():
    usuario = usuario_base(mfa_activo=False, roles=["AdministratorAccess", "admin"])
    analizador = AnalizadorIAM([usuario])
    analizador.ejecutar_auditoria()
    mfa = [h for h in analizador.hallazgos if h.categoria == "MFA"]
    assert mfa
    assert mfa[0].severidad == Severidad.CRITICA


def test_billing_admin_no_es_privilegio_excesivo():
    usuario = usuario_base(roles=["billing_admin", "developer"])
    analizador = AnalizadorIAM([usuario])
    analizador.ejecutar_auditoria()
    assert "PRIVILEGIO_EXCESIVO" not in _categorias(analizador)


def test_privilegio_excesivo_azure_y_aws():
    aws = usuario_base(id="aws", roles=["AdministratorAccess"])
    azure = usuario_base(id="az", email="ga@corp.com", roles=["Global Administrator"])
    custom = usuario_base(id="custom", email="c@corp.com", roles=["CustomAdmin"], privilegiado=True)
    analizador = AnalizadorIAM([aws, azure, custom])
    analizador.ejecutar_auditoria()
    privilegiados = [h for h in analizador.hallazgos if h.categoria == "PRIVILEGIO_EXCESIVO"]
    assert {h.usuario_id for h in privilegiados} == {"aws", "az", "custom"}


def test_mfa_no_se_exige_sin_consola():
    usuario = usuario_base(mfa_activo=False, tiene_consola=False, roles=["viewer"])
    analizador = AnalizadorIAM([usuario])
    analizador.ejecutar_auditoria()
    assert "MFA" not in _categorias(analizador)


def test_mfa_no_se_inventa_si_consola_no_determinada():
    usuario = usuario_base(
        mfa_activo=False,
        tiene_consola=False,
        consola_determinada=False,
        roles=["viewer"],
    )
    analizador = AnalizadorIAM([usuario])
    analizador.ejecutar_auditoria()
    assert "MFA" not in _categorias(analizador)
    assert any(c.control == "mfa" for c in analizador.controles_fallidos)


def test_inactividad_no_auditable_no_marca_nunca_inicio():
    usuario = usuario_base(ultimo_acceso=None, ultimo_acceso_auditable=False)
    analizador = AnalizadorIAM([usuario])
    analizador.ejecutar_auditoria()
    assert "INACTIVIDAD" not in _categorias(analizador)


def test_cuenta_deshabilitada_con_key_y_privilegio():
    usuario = usuario_base(
        activo=False,
        roles=["admin"],
        access_keys=[key_base()],
        tiene_consola=False,
    )
    analizador = AnalizadorIAM([usuario])
    analizador.ejecutar_auditoria()
    hallazgos = [h for h in analizador.hallazgos if h.categoria == "CUENTA_DESHABILITADA_CON_ACCESO"]
    assert hallazgos
    assert hallazgos[0].severidad == Severidad.CRITICA


def test_cuenta_deshabilitada_sin_acceso_residual_se_omite():
    usuario = usuario_base(activo=False, roles=["viewer"], access_keys=[], tiene_consola=False)
    analizador = AnalizadorIAM([usuario])
    analizador.ejecutar_auditoria()
    assert analizador.hallazgos == []


def test_password_cambio_obligatorio():
    usuario = usuario_base(password_cambio_obligatorio=True)
    analizador = AnalizadorIAM([usuario])
    analizador.ejecutar_auditoria()
    assert "PASSWORD_CAMBIO_OBLIGATORIO" in _categorias(analizador)


def test_datetimes_utc_en_inactividad():
    usuario = usuario_base(ultimo_acceso=ahora_utc() - timedelta(days=120))
    analizador = AnalizadorIAM([usuario])
    analizador.ejecutar_auditoria()
    inactivos = [h for h in analizador.hallazgos if h.categoria == "INACTIVIDAD"]
    assert inactivos
    assert "120" in inactivos[0].descripcion or "119" in inactivos[0].descripcion


def test_resumen_timestamp_utc():
    analizador = AnalizadorIAM([usuario_base()])
    analizador.ejecutar_auditoria()
    ts = analizador.resumen()["timestamp"]
    assert ts.endswith("+00:00") or ts.endswith("Z")
