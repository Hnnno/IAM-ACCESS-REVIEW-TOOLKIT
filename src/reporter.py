"""
Generación de reportes HTML a partir de la plantilla front.html.
Export a JSON y CSV.
"""

from __future__ import annotations

import csv
import html
import json
import os
import re
from typing import Optional

from .iam_analyzer import AnalizadorIAM, Severidad, ahora_utc

_BADGE_CLASS = {
    Severidad.CRITICA: "badge badge-critica",
    Severidad.ALTA:    "badge badge-alta",
    Severidad.MEDIA:   "badge badge-media",
    Severidad.BAJA:    "badge badge-baja",
}

_DIR = os.path.dirname(__file__)
_PLANTILLA_PATH = os.path.join(_DIR, "..", "front.html")
_CSS_PATH = os.path.join(_DIR, "report.css")
_JS_PATH = os.path.join(_DIR, "report.js")
_MITRE_URL = "https://attack.mitre.org/techniques/{}"
_MITRE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_PLACEHOLDER_RE = re.compile(r"%%[A-Z0-9_]+%%")
_CSV_PELIGROSOS = ("=", "+", "-", "@", "\t", "\r")


def _esc(valor) -> str:
    if valor is None:
        return ""
    return html.escape(str(valor), quote=True)


def _leer_archivo(ruta: str) -> str:
    with open(ruta, "r", encoding="utf-8") as f:
        return f.read()


def _cargar_plantilla() -> str:
    return _leer_archivo(_PLANTILLA_PATH)


def _mitre_url(mitre_id: Optional[str]) -> Optional[str]:
    if not mitre_id or not _MITRE_RE.match(mitre_id):
        return None
    tid = mitre_id.replace(".", "/")
    return _MITRE_URL.format(tid)


def _etiqueta_usuario(analizador: AnalizadorIAM, usuario_id: str) -> str:
    for usuario in analizador.usuarios:
        if usuario.id == usuario_id:
            if usuario.nombre and usuario.nombre != usuario.id:
                return f"{usuario.nombre} ({usuario.id})"
            return usuario.nombre or usuario.id
    return usuario_id


def _fila(h, idx: int, analizador: AnalizadorIAM) -> str:
    badge = (
        f'<span class="{_BADGE_CLASS[h.severidad]}">{_esc(h.severidad.value)}</span>'
    )
    if h.origen == "manual":
        badge += '<span class="badge-manual">MANUAL</span>'

    url = _mitre_url(h.mitre_id)
    if url:
        mitre_resumen = (
            f'<a class="mitre-tag" href="{_esc(url)}" target="_blank" '
            f'rel="noopener noreferrer">{_esc(h.mitre_id)}</a>'
        )
        mitre_detalle = (
            f'<div class="detalle-mitre">'
            f'<span class="detalle-lbl">MITRE ATT&amp;CK</span>'
            f'<a class="mitre-link" href="{_esc(url)}" target="_blank" '
            f'rel="noopener noreferrer">{_esc(h.mitre_id)}</a>'
            f'</div>'
        )
    else:
        mitre_resumen = '<span style="color:#ddd">—</span>'
        mitre_detalle = ""

    nota_html = ""
    if h.nota:
        nota_html = (
            f'<div class="detalle-nota">'
            f'<p class="detalle-lbl">Nota</p>'
            f'<p class="detalle-val">{_esc(h.nota)}</p>'
            f'</div>'
        )
    origen_html = (
        f'<p class="detalle-lbl">Origen</p>'
        f'<p class="detalle-val">{_esc(h.origen)}</p>'
    )

    usuario_txt = _etiqueta_usuario(analizador, h.usuario_id)

    resumen = (
        f'<tr class="fila-resumen" data-idx="{idx}" data-sev="{_esc(h.severidad.value)}" '
        f'onclick="toggleDetalle({idx})">'
        f'<td>{badge}</td>'
        f'<td>{_esc(h.categoria.replace("_", " "))}</td>'
        f'<td style="color:#555;font-size:12px">{_esc(usuario_txt)}</td>'
        f'<td>{_esc(h.descripcion)}</td>'
        f'<td style="text-align:center">{mitre_resumen}</td>'
        f'<td class="col-toggle">▼</td>'
        f'</tr>'
    )

    detalle = (
        f'<tr class="fila-detalle" id="detalle-{idx}">'
        f'<td colspan="6">'
        f'<div class="detalle-grid detalle-inner">'
        f'<div>'
        f'<p class="detalle-lbl">Recomendación</p>'
        f'<p class="detalle-val">{_esc(h.recomendacion)}</p>'
        f'{origen_html}'
        f'{nota_html}'
        f'</div>'
        f'{mitre_detalle}'
        f'</div>'
        f'</td>'
        f'</tr>'
    )

    return resumen + detalle


def _pct(valor: int, total: int) -> int:
    if total == 0:
        return 0
    return round(valor * 100 / total)


def _seccion_sin_auditar(fallos: list) -> tuple[str, str]:
    if not fallos:
        return "", ""

    metrica = (
        f'<div class="metrica-card sin-aud">'
        f'<span class="num num-sin-aud">{_esc(len(fallos))}</span>'
        f'<span class="lbl">Sin auditar</span>'
        f'</div>'
    )

    filas = "".join(
        f'<tr>'
        f'<td>{_esc(f.usuario_id)}</td>'
        f'<td>{_esc(f.control)}</td>'
        f'<td>{_esc(f.motivo)}</td>'
        f'</tr>'
        for f in fallos
    )

    seccion = (
        f'<div class="sin-auditar">'
        f'<div class="sin-auditar-header">Controles no auditados ({_esc(len(fallos))})</div>'
        f'<table class="sin-aud-tabla"><tbody>{filas}</tbody></table>'
        f'</div>'
    )

    return metrica, seccion


def _nombre_con_timestamp(base: str = "reports/reporte_iam", ext: str = "html") -> str:
    ts = ahora_utc().strftime("%Y-%m-%d_%H-%M-%S")
    return f"{base}_{ts}.{ext}"


def _sustituir_placeholders(plantilla: str, valores: dict[str, str]) -> str:
    """Sustituye placeholders en una sola pasada para evitar re-expansión."""

    def reemplazo(match: re.Match) -> str:
        token = match.group(0)
        return valores.get(token, token)

    return _PLACEHOLDER_RE.sub(reemplazo, plantilla)


def generar_html(
    analizador: AnalizadorIAM,
    titulo: str = "IAM Access Review",
    entorno_nombre: str = "—",
    entorno_fuente: str = "—",
    entorno_responsable: str = "—",
    entorno_notas: str = "—",
) -> str:
    resumen  = analizador.resumen()
    hallazgos = sorted(analizador.hallazgos, key=lambda h: list(Severidad).index(h.severidad))
    metrica_sin_auditar, seccion_sin_auditar = _seccion_sin_auditar(analizador.controles_fallidos)

    total    = resumen["total_hallazgos"]
    criticos = resumen["por_severidad"].get("CRÍTICA", 0)
    altos    = resumen["por_severidad"].get("ALTA", 0)
    medios   = resumen["por_severidad"].get("MEDIA", 0)
    bajos    = resumen["por_severidad"].get("BAJA", 0)

    valores = {
        "%%CSS%%":                  _leer_archivo(_CSS_PATH),
        "%%JS%%":                   _leer_archivo(_JS_PATH),
        "%%TITULO%%":               _esc(titulo),
        "%%FECHA%%":                _esc(ahora_utc().strftime("%d %b %Y, %H:%M UTC")),
        "%%USUARIOS_ACTIVOS%%":     _esc(resumen["usuarios_activos"]),
        "%%USUARIOS_TOTALES%%":     _esc(resumen["total_usuarios"]),
        "%%TOTAL%%":                _esc(total),
        "%%CRITICOS%%":             _esc(criticos),
        "%%ALTOS%%":                _esc(altos),
        "%%MEDIOS%%":               _esc(medios),
        "%%BAJOS%%":                _esc(bajos),
        "%%PCT_CRITICA%%":          _esc(_pct(criticos, total)),
        "%%PCT_ALTA%%":             _esc(_pct(altos, total)),
        "%%PCT_MEDIA%%":            _esc(_pct(medios, total)),
        "%%PCT_BAJA%%":             _esc(_pct(bajos, total)),
        "%%FILAS%%":                "".join(
            _fila(h, i, analizador) for i, h in enumerate(hallazgos)
        ),
        "%%METRICA_SIN_AUDITAR%%":  metrica_sin_auditar,
        "%%SECCION_SIN_AUDITAR%%":  seccion_sin_auditar,
        "%%ENTORNO_NOMBRE%%":       _esc(entorno_nombre),
        "%%ENTORNO_FUENTE%%":       _esc(entorno_fuente),
        "%%ENTORNO_RESPONSABLE%%":  _esc(entorno_responsable),
        "%%ENTORNO_NOTAS%%":        _esc(entorno_notas),
    }

    return _sustituir_placeholders(_cargar_plantilla(), valores)


def guardar_reporte(html_reporte: str, ruta: Optional[str] = None) -> str:
    if ruta is None:
        ruta = _nombre_con_timestamp("reports/reporte_iam", "html")
    directorio = os.path.dirname(ruta) or "."
    os.makedirs(directorio, exist_ok=True)
    with open(ruta, "w", encoding="utf-8") as f:
        f.write(html_reporte)
    print(f"[+] Reporte HTML guardado en: {ruta}")
    return ruta


def _csv_seguro(valor) -> str:
    if valor is None:
        return ""
    texto = str(valor)
    if texto and texto[0] in _CSV_PELIGROSOS:
        return "'" + texto
    return texto


def _serializar_hallazgo(h, analizador: AnalizadorIAM) -> dict:
    return {
        "severidad":     h.severidad.value,
        "categoria":     h.categoria,
        "usuario_id":    h.usuario_id,
        "usuario":       _etiqueta_usuario(analizador, h.usuario_id),
        "descripcion":   h.descripcion,
        "recomendacion": h.recomendacion,
        "mitre_id":      h.mitre_id,
        "origen":        h.origen,
        "nota":          h.nota,
    }


# ── Export ─────────────────────────────────────────────────────────────────────

def exportar_json(analizador: AnalizadorIAM, ruta: Optional[str] = None) -> str:
    if ruta is None:
        ruta = _nombre_con_timestamp("reports/reporte_iam", "json")
    os.makedirs(os.path.dirname(ruta) or ".", exist_ok=True)
    resumen = analizador.resumen()
    datos = {
        "generado":  resumen["timestamp"],
        "resumen":   resumen,
        "hallazgos": [_serializar_hallazgo(h, analizador) for h in analizador.hallazgos],
        "controles_no_auditados": [
            {"usuario_id": c.usuario_id, "control": c.control, "motivo": c.motivo}
            for c in analizador.controles_fallidos
        ],
    }
    with open(ruta, "w", encoding="utf-8") as f:
        json.dump(datos, f, ensure_ascii=False, indent=2)
    print(f"[+] JSON exportado en: {ruta}")
    return ruta


def exportar_csv(analizador: AnalizadorIAM, ruta: Optional[str] = None) -> str:
    if ruta is None:
        ruta = _nombre_con_timestamp("reports/reporte_iam", "csv")
    os.makedirs(os.path.dirname(ruta) or ".", exist_ok=True)
    campos = [
        "severidad", "categoria", "usuario_id", "usuario", "descripcion",
        "recomendacion", "mitre_id", "origen", "nota",
    ]
    with open(ruta, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=campos)
        writer.writeheader()
        for h in analizador.hallazgos:
            fila = _serializar_hallazgo(h, analizador)
            writer.writerow({k: _csv_seguro(fila.get(k)) for k in campos})
    print(f"[+] CSV exportado en: {ruta}")
    return ruta
