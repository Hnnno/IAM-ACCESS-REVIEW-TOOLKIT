from __future__ import annotations

import csv
import json

from src.iam_analyzer import AnalizadorIAM, Hallazgo, Severidad
from src.reporter import exportar_csv, exportar_json, generar_html

from tests.conftest import usuario_base


def _analizador_con_hallazgo(**kwargs) -> AnalizadorIAM:
    usuario = usuario_base()
    analizador = AnalizadorIAM([usuario])
    datos = dict(
        severidad=Severidad.ALTA,
        categoria="MFA",
        usuario_id=usuario.id,
        descripcion="desc",
        recomendacion="rec",
        mitre_id="T1078",
    )
    datos.update(kwargs)
    analizador.hallazgos.append(Hallazgo(**datos))
    return analizador


def test_html_escapa_xss_y_no_reexpande_placeholders():
    analizador = _analizador_con_hallazgo(
        descripcion='<script>alert(1)</script> %%FILAS%%',
        recomendacion='"><img src=x onerror=alert(1)>',
        nota='<b>nota</b>',
        origen="manual",
    )
    html = generar_html(
        analizador,
        titulo='<svg onload=alert(1)>',
        entorno_notas='%%FILAS%%',
    )
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<img src=x" not in html
    assert "%%FILAS%%" in html  # el valor escapado/literal no se reexpande como filas extra
    assert html.count('class="fila-resumen"') == 1
    assert "detalle-nota" in html
    assert "ana.garcia" in html
    assert 'rel="noopener noreferrer"' in html


def test_mitre_id_invalido_no_genera_url():
    analizador = _analizador_con_hallazgo(mitre_id='T1078" onclick="alert(1)')
    html = generar_html(analizador)
    assert "attack.mitre.org" not in html
    assert 'onclick="alert(1)' not in html
    assert "T1078&quot;" in html or "—" in html


def test_csv_formula_injection(tmp_path):
    analizador = _analizador_con_hallazgo(descripcion="=CMD()", recomendacion="+1+1")
    ruta = tmp_path / "out.csv"
    exportar_csv(analizador, str(ruta))
    with open(ruta, encoding="utf-8") as f:
        filas = list(csv.DictReader(f))
    assert filas[0]["descripcion"].startswith("'=")
    assert filas[0]["recomendacion"].startswith("'+")
    assert "origen" in filas[0]
    assert "nota" in filas[0]


def test_json_incluye_nota_y_origen(tmp_path):
    analizador = _analizador_con_hallazgo(nota="revisar", origen="manual")
    ruta = tmp_path / "out.json"
    exportar_json(analizador, str(ruta))
    datos = json.loads(ruta.read_text(encoding="utf-8"))
    assert datos["hallazgos"][0]["nota"] == "revisar"
    assert datos["hallazgos"][0]["origen"] == "manual"
    assert "ana.garcia" in datos["hallazgos"][0]["usuario"]


def test_csv_prefijos_peligrosos(tmp_path):
    analizador = AnalizadorIAM([usuario_base()])
    for valor in ("=1", "+1", "-1", "@sum", "\tTAB", "\rCR"):
        analizador.hallazgos.append(Hallazgo(
            severidad=Severidad.BAJA,
            categoria="X",
            usuario_id="u1",
            descripcion=valor,
            recomendacion="ok",
        ))
    ruta = tmp_path / "p.csv"
    exportar_csv(analizador, str(ruta))
    contenido = ruta.read_text(encoding="utf-8")
    assert "'=1" in contenido
    assert "'+1" in contenido
    assert "'-1" in contenido
    assert "'@sum" in contenido
