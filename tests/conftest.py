from __future__ import annotations

from datetime import timedelta

from src.iam_analyzer import AccessKey, Usuario, ahora_utc


def usuario_base(**kwargs) -> Usuario:
    ahora = ahora_utc()
    datos = dict(
        id="u1",
        nombre="ana.garcia",
        email="ana.garcia@corp.com",
        roles=["viewer"],
        mfa_activo=True,
        ultimo_acceso=ahora - timedelta(days=1),
        activo=True,
        tiene_consola=True,
    )
    datos.update(kwargs)
    return Usuario(**datos)


def key_base(**kwargs) -> AccessKey:
    ahora = ahora_utc()
    datos = dict(
        key_id="AKIAIOSFODNN7EXAMPLE",
        activa=True,
        creada=ahora - timedelta(days=10),
        ultimo_uso=ahora - timedelta(days=1),
    )
    datos.update(kwargs)
    return AccessKey(**datos)
