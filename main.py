"""
Punto de entrada del toolkit.
Uso:
  python main.py                          # datos de demo
  python main.py --fuente aws             # AWS IAM (credenciales en entorno)
  python main.py --fuente aws --perfil mi-perfil
  python main.py --fuente azure           # requiere AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET
  python main.py --fuente ldap            # requiere LDAP_HOST, LDAP_USER, LDAP_PASSWORD, LDAP_BASE_DN
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import timedelta
from typing import Optional

sys.path.insert(0, os.path.dirname(__file__))

from src.iam_analyzer import AccessKey, AnalizadorIAM, Usuario, ahora_utc
from src.reporter import exportar_csv, exportar_json, generar_html, guardar_reporte


def _demo_usuarios() -> list[Usuario]:
    ahora = ahora_utc()
    return [
        Usuario(
            id="usr_001", nombre="ana.garcia", email="ana.garcia@corp.com",
            roles=["admin", "developer"], mfa_activo=False,
            ultimo_acceso=ahora - timedelta(days=2),
            activo=True, permisos_directos=[], grupos=["devops"],
            access_keys=[
                AccessKey(
                    key_id="AKIAIOSFODNN7EXAMPLE",
                    activa=True,
                    creada=ahora - timedelta(days=110),
                    ultimo_uso=ahora - timedelta(days=5),
                    servicio_ultimo_uso="s3"
                )
            ],
            password_ultima_rotacion=ahora - timedelta(days=400),
            tiene_consola=True,
            es_cuenta_servicio=False,
        ),
        Usuario(
            id="usr_002", nombre="carlos.mendez", email="carlos.mendez@corp.com",
            roles=["viewer"], mfa_activo=True,
            ultimo_acceso=ahora - timedelta(days=120),
            activo=True, permisos_directos=[], grupos=["soporte"],
            access_keys=[],
            password_ultima_rotacion=ahora - timedelta(days=200),
            tiene_consola=True,
            es_cuenta_servicio=False,
        ),
        Usuario(
            id="usr_003", nombre="laura.soto", email="laura.soto@corp.com",
            roles=["owner", "billing_admin", "developer", "auditor"],
            mfa_activo=False, ultimo_acceso=None,
            activo=True, permisos_directos=["s3:DeleteBucket", "iam:CreateUser"],
            grupos=[],
            access_keys=[
                AccessKey(
                    key_id="AKIAI44QH8DHBEXAMPLE",
                    activa=True,
                    creada=ahora - timedelta(days=200),
                    ultimo_uso=None,
                    servicio_ultimo_uso=None,
                )
            ],
            password_ultima_rotacion=None,
            tiene_consola=True,
            es_cuenta_servicio=False,
        ),
        Usuario(
            id="usr_004", nombre="svc-deploy-ci", email="svc-deploy-ci@corp.com",
            roles=["developer"], mfa_activo=True,
            ultimo_acceso=ahora - timedelta(days=1),
            activo=True, permisos_directos=["ec2:TerminateInstances"],
            grupos=["engineering"],
            access_keys=[
                AccessKey(
                    key_id="AKIAIOSFODNN8EXAMPLE",
                    activa=True,
                    creada=ahora - timedelta(days=95),
                    ultimo_uso=ahora - timedelta(days=60),
                    servicio_ultimo_uso="ec2"
                )
            ],
            password_ultima_rotacion=ahora - timedelta(days=30),
            tiene_consola=True,
            es_cuenta_servicio=True,
        ),
        Usuario(
            id="usr_005", nombre="sofia.vargas", email="sofia.vargas@corp.com",
            roles=["superuser"], mfa_activo=True,
            ultimo_acceso=ahora - timedelta(days=1),
            activo=True, permisos_directos=[], grupos=["security"],
            access_keys=[],
            password_ultima_rotacion=ahora - timedelta(days=60),
            tiene_consola=True,
            es_cuenta_servicio=False,
        ),
        Usuario(
            id="usr_006", nombre="diego.herrera", email="diego.herrera@corp.com",
            roles=["viewer"], mfa_activo=True,
            ultimo_acceso=ahora - timedelta(days=200),
            activo=False, permisos_directos=[], grupos=[],
            access_keys=[],
            password_ultima_rotacion=None,
            tiene_consola=False,
            es_cuenta_servicio=False,
        ),
    ]


def imprimir_resumen_cli(analizador: AnalizadorIAM) -> None:
    colores = {
        "CRÍTICA": "\033[91m",
        "ALTA":    "\033[31m",
        "MEDIA":   "\033[93m",
        "BAJA":    "\033[94m",
    }
    reset = "\033[0m"
    nombres = {u.id: u.nombre for u in analizador.usuarios}

    print("\n" + "═" * 60)
    print("  IAM ACCESS REVIEW TOOLKIT")
    print("═" * 60)

    r = analizador.resumen()
    print(f"\n  Usuarios: {r['usuarios_activos']} activos / {r['total_usuarios']} totales")
    print(f"  Hallazgos: {r['total_hallazgos']}\n")

    for h in analizador.hallazgos:
        color = colores.get(h.severidad.value, "")
        etiqueta = nombres.get(h.usuario_id, h.usuario_id)
        print(f"  {color}[{h.severidad.value}]{reset} {h.categoria}")
        print(f"         → {etiqueta} ({h.usuario_id}): {h.descripcion}")
        if h.mitre_id:
            print(f"         → MITRE: {h.mitre_id}")
        if h.nota:
            print(f"         → Nota: {h.nota}")
        print()

    print("═" * 60 + "\n")


def cargar_usuarios(fuente: str, perfil: Optional[str] = None) -> tuple[list[Usuario], list]:
    if fuente == "demo":
        print("[*] Usando datos de demostración")
        return _demo_usuarios(), []

    if fuente == "aws":
        from src.aws_connector import ConectorAWSIAM
        print("[*] Conectando a AWS IAM...")
        conector = ConectorAWSIAM(perfil=perfil)
        usuarios, fallos = conector.obtener_usuarios()
        print(f"[+] {len(usuarios)} usuarios obtenidos de AWS IAM")
        return usuarios, fallos

    if fuente == "azure":
        from src.azure_connector import ConectorAzureAD
        print("[*] Conectando a Azure AD / Entra ID...")
        conector = ConectorAzureAD()
        usuarios, fallos = conector.obtener_usuarios()
        print(f"[+] {len(usuarios)} usuarios obtenidos de Azure AD")
        return usuarios, fallos

    if fuente == "ldap":
        from src.ldap_connector import ConectorLDAP
        print("[*] Conectando a LDAP / Active Directory...")
        conector = ConectorLDAP()
        usuarios, fallos = conector.obtener_usuarios()
        print(f"[+] {len(usuarios)} usuarios obtenidos de Active Directory")
        return usuarios, fallos

    raise ValueError(f"Fuente no reconocida: {fuente}")


def _aplicar_entradas_manuales(analizador: AnalizadorIAM, antes_de_auditoria: bool) -> None:
    try:
        from src import entradas
    except ImportError:
        return
    if antes_de_auditoria:
        entradas.aplicar_entradas(analizador)
    else:
        entradas.aplicar_notas(analizador)


def _ruta_export(salida: str, extension: str) -> str:
    base, ext = os.path.splitext(salida)
    if ext.lower() in {".html", ".json", ".csv"}:
        return base + "." + extension
    return os.path.join(salida, f"reporte_iam.{extension}")


def _exportar(analizador: AnalizadorIAM, formato: str, salida: str, fuente: str) -> None:
    os.makedirs(os.path.dirname(salida) or ".", exist_ok=True)
    formatos = ["html", "json", "csv"] if formato == "todos" else [formato]
    if "html" in formatos:
        html = generar_html(
            analizador,
            entorno_fuente=fuente,
            entorno_nombre=fuente.upper(),
        )
        guardar_reporte(html, _ruta_export(salida, "html") if formato == "todos" else salida)
    if "json" in formatos:
        exportar_json(analizador, _ruta_export(salida, "json"))
    if "csv" in formatos:
        exportar_csv(analizador, _ruta_export(salida, "csv"))


def _enviar_alertas(analizador: AnalizadorIAM, args: argparse.Namespace) -> None:
    errores = []
    if args.slack:
        from src.alertas import ClienteSlack
        if not ClienteSlack(webhook_url=args.slack_url).enviar(analizador):
            errores.append("No se pudo enviar la alerta a Slack.")
    if args.teams:
        from src.alertas import ClienteTeams
        if not ClienteTeams(webhook_url=args.teams_url).enviar(analizador):
            errores.append("No se pudo enviar la alerta a Teams.")
    if errores:
        raise RuntimeError(" ".join(errores))


def construir_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="IAM Access Review Toolkit")
    parser.add_argument("--fuente", choices=["demo", "aws", "azure", "ldap"], default="demo")
    parser.add_argument("--perfil", help="Perfil AWS (opcional)", default=None)
    parser.add_argument("--salida", default="reports/reporte_iam.html")
    parser.add_argument(
        "--exportar",
        choices=["html", "json", "csv", "todos"],
        default="html",
        help="Formato de exportación (por defecto html)",
    )
    parser.add_argument("--slack", action="store_true", help="Enviar alertas a Slack")
    parser.add_argument("--teams", action="store_true", help="Enviar alertas a Microsoft Teams")
    parser.add_argument("--slack-url", default=None, help="Webhook de Slack (HTTPS)")
    parser.add_argument("--teams-url", default=None, help="Webhook de Teams / Workflows (HTTPS)")
    parser.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="Salir con código 2 si hay hallazgos CRÍTICA",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = construir_parser()
    args = parser.parse_args(argv)

    try:
        usuarios, fallos_conector = cargar_usuarios(args.fuente, args.perfil)
    except Exception as e:
        print(f"[!] Error: {e}")
        return 1

    analizador = AnalizadorIAM(usuarios)
    _aplicar_entradas_manuales(analizador, antes_de_auditoria=True)
    analizador.ejecutar_auditoria()
    analizador.controles_fallidos.extend(fallos_conector)
    _aplicar_entradas_manuales(analizador, antes_de_auditoria=False)

    imprimir_resumen_cli(analizador)
    _exportar(analizador, args.exportar, args.salida, args.fuente)

    try:
        _enviar_alertas(analizador, args)
    except Exception as e:
        print(f"[!] Error al enviar alertas: {e}")
        return 1

    if args.fail_on_critical:
        criticos = analizador.resumen()["por_severidad"].get("CRÍTICA", 0)
        if criticos:
            print(f"[!] {criticos} hallazgo(s) CRÍTICA. Código de salida 2.")
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
