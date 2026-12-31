from __future__ import annotations

import logging

from src import entradas
from src.iam_analyzer import AnalizadorIAM, Hallazgo, Severidad

from tests.conftest import usuario_base


def _hallazgo_manual(usuario_id: str, descripcion: str = "Hallazgo de revisión manual.") -> Hallazgo:
    return Hallazgo(
        severidad=Severidad.ALTA,
        categoria="REVISION_MANUAL",
        usuario_id=usuario_id,
        descripcion=descripcion,
        recomendacion="Revisar el caso con el responsable.",
        origen="manual",
    )


def _vaciar_entradas(monkeypatch) -> None:
    monkeypatch.setattr(entradas, "USUARIOS_MANUALES", [])
    monkeypatch.setattr(entradas, "HALLAZGOS_MANUALES", [])
    monkeypatch.setattr(entradas, "NOTAS", {})


def test_aplicar_entradas_agrega_usuario_y_hallazgo(monkeypatch):
    _vaciar_entradas(monkeypatch)
    existente = usuario_base(id="u1")
    manual = usuario_base(id="ext_001", nombre="proveedor.externo", email="proveedor@externa.com")
    hallazgo = _hallazgo_manual("u1")
    monkeypatch.setattr(entradas, "USUARIOS_MANUALES", [manual])
    monkeypatch.setattr(entradas, "HALLAZGOS_MANUALES", [hallazgo])

    analizador = AnalizadorIAM([existente])
    entradas.aplicar_entradas(analizador)

    assert [u.id for u in analizador.usuarios] == ["u1", "ext_001"]
    assert len(analizador.hallazgos) == 1
    assert analizador.hallazgos[0].origen == "manual"
    assert analizador.hallazgos[0].usuario_id == "u1"
    assert analizador.hallazgos[0].categoria == "REVISION_MANUAL"


def test_aplicar_entradas_vacio_no_modifica_analizador(monkeypatch):
    _vaciar_entradas(monkeypatch)
    analizador = AnalizadorIAM([usuario_base()])
    entradas.aplicar_entradas(analizador)
    assert [u.id for u in analizador.usuarios] == ["u1"]
    assert analizador.hallazgos == []


def test_aplicar_notas_adjunta_nota_a_hallazgos_del_usuario(monkeypatch):
    _vaciar_entradas(monkeypatch)
    usuario = usuario_base(mfa_activo=False)
    analizador = AnalizadorIAM([usuario])
    analizador.ejecutar_auditoria()
    assert analizador.hallazgos
    monkeypatch.setattr(entradas, "NOTAS", {"u1": "Usuario en proceso de offboarding."})

    entradas.aplicar_notas(analizador)

    assert all(h.nota == "Usuario en proceso de offboarding." for h in analizador.hallazgos)


def test_aplicar_notas_no_toca_hallazgos_de_otros_usuarios(monkeypatch):
    _vaciar_entradas(monkeypatch)
    uno = usuario_base(id="u1", mfa_activo=False)
    dos = usuario_base(id="u2", nombre="bruno", email="bruno@corp.com", mfa_activo=False)
    analizador = AnalizadorIAM([uno, dos])
    analizador.ejecutar_auditoria()
    monkeypatch.setattr(entradas, "NOTAS", {"u1": "solo u1"})

    entradas.aplicar_notas(analizador)

    notas_u1 = {h.nota for h in analizador.hallazgos if h.usuario_id == "u1"}
    notas_u2 = {h.nota for h in analizador.hallazgos if h.usuario_id == "u2"}
    assert notas_u1 == {"solo u1"}
    assert notas_u2 == {None}


def test_usuario_manual_duplicado_advierte_y_se_agrega(monkeypatch, caplog):
    _vaciar_entradas(monkeypatch)
    existente = usuario_base(id="u1", nombre="conector")
    duplicado = usuario_base(id="u1", nombre="manual", email="manual@corp.com")
    monkeypatch.setattr(entradas, "USUARIOS_MANUALES", [duplicado])

    analizador = AnalizadorIAM([existente])
    with caplog.at_level(logging.WARNING, logger="src.entradas"):
        entradas.aplicar_entradas(analizador)

    assert [u.nombre for u in analizador.usuarios] == ["conector", "manual"]
    assert any("duplicado" in r.message and "u1" in r.message for r in caplog.records)


def test_usuarios_manuales_con_mismo_id_tambien_advierten(monkeypatch, caplog):
    _vaciar_entradas(monkeypatch)
    primero = usuario_base(id="ext_001", nombre="uno")
    segundo = usuario_base(id="ext_001", nombre="dos", email="dos@corp.com")
    monkeypatch.setattr(entradas, "USUARIOS_MANUALES", [primero, segundo])

    analizador = AnalizadorIAM([])
    with caplog.at_level(logging.WARNING, logger="src.entradas"):
        entradas.aplicar_entradas(analizador)

    assert [u.nombre for u in analizador.usuarios] == ["uno", "dos"]
    assert any("duplicado" in r.message and "ext_001" in r.message for r in caplog.records)


def test_hallazgo_manual_usuario_inexistente_advierte_y_se_registra(monkeypatch, caplog):
    _vaciar_entradas(monkeypatch)
    hallazgo = _hallazgo_manual("fantasma")
    monkeypatch.setattr(entradas, "HALLAZGOS_MANUALES", [hallazgo])

    analizador = AnalizadorIAM([usuario_base()])
    with caplog.at_level(logging.WARNING, logger="src.entradas"):
        entradas.aplicar_entradas(analizador)

    assert len(analizador.hallazgos) == 1
    assert analizador.hallazgos[0].usuario_id == "fantasma"
    assert analizador.hallazgos[0].origen == "manual"
    assert any("inexistente" in r.message and "fantasma" in r.message for r in caplog.records)


def test_hallazgo_manual_sobre_usuario_manual_recien_agregado_no_advierte(monkeypatch, caplog):
    _vaciar_entradas(monkeypatch)
    manual = usuario_base(id="ext_001", nombre="proveedor.externo", email="proveedor@externa.com")
    monkeypatch.setattr(entradas, "USUARIOS_MANUALES", [manual])
    monkeypatch.setattr(entradas, "HALLAZGOS_MANUALES", [_hallazgo_manual("ext_001")])

    analizador = AnalizadorIAM([usuario_base()])
    with caplog.at_level(logging.WARNING, logger="src.entradas"):
        entradas.aplicar_entradas(analizador)

    assert analizador.hallazgos[0].usuario_id == "ext_001"
    assert caplog.records == []


def test_nota_usuario_inexistente_advierte_y_no_altera_hallazgos(monkeypatch, caplog):
    _vaciar_entradas(monkeypatch)
    usuario = usuario_base(mfa_activo=False)
    analizador = AnalizadorIAM([usuario])
    analizador.ejecutar_auditoria()
    notas_antes = [h.nota for h in analizador.hallazgos]
    monkeypatch.setattr(entradas, "NOTAS", {"no_existe": "esta nota se perdería en silencio"})

    with caplog.at_level(logging.WARNING, logger="src.entradas"):
        entradas.aplicar_notas(analizador)

    assert [h.nota for h in analizador.hallazgos] == notas_antes
    assert any("inexistente" in r.message and "no_existe" in r.message for r in caplog.records)
    assert any("no se adjuntó" in r.message and "no_existe" in r.message for r in caplog.records)


def test_nota_se_adjunta_a_hallazgo_manual_huerfano(monkeypatch, caplog):
    _vaciar_entradas(monkeypatch)
    analizador = AnalizadorIAM([usuario_base(mfa_activo=False)])
    analizador.agregar_hallazgo_manual(_hallazgo_manual("fantasma"))
    analizador.ejecutar_auditoria()
    monkeypatch.setattr(entradas, "NOTAS", {"fantasma": "nota sobre hallazgo huérfano"})

    with caplog.at_level(logging.WARNING, logger="src.entradas"):
        entradas.aplicar_notas(analizador)

    huerfanos = [h for h in analizador.hallazgos if h.usuario_id == "fantasma"]
    assert huerfanos
    assert huerfanos[0].nota == "nota sobre hallazgo huérfano"
    assert any("inexistente" in r.message and "fantasma" in r.message for r in caplog.records)
    assert not any("no se adjuntó" in r.message for r in caplog.records)


def test_entradas_validas_no_emiten_advertencias(monkeypatch, caplog):
    _vaciar_entradas(monkeypatch)
    existente = usuario_base(id="u1", mfa_activo=False)
    manual = usuario_base(id="ext_001", nombre="proveedor.externo", email="proveedor@externa.com")
    monkeypatch.setattr(entradas, "USUARIOS_MANUALES", [manual])
    monkeypatch.setattr(entradas, "HALLAZGOS_MANUALES", [_hallazgo_manual("u1")])
    monkeypatch.setattr(entradas, "NOTAS", {"u1": "contexto válido"})

    analizador = AnalizadorIAM([existente])
    with caplog.at_level(logging.WARNING, logger="src.entradas"):
        entradas.aplicar_entradas(analizador)
        analizador.ejecutar_auditoria()
        entradas.aplicar_notas(analizador)

    assert caplog.records == []
    assert any(h.nota == "contexto válido" for h in analizador.hallazgos if h.usuario_id == "u1")
