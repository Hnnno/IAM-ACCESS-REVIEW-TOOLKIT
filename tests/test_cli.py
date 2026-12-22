from __future__ import annotations

import json
from pathlib import Path

from main import construir_parser, main


def test_parser_incluye_flags_readme():
    parser = construir_parser()
    args = parser.parse_args([
        "--fuente", "ldap",
        "--exportar", "todos",
        "--slack",
        "--teams",
        "--slack-url", "https://hooks.slack.com/services/T/B/X",
        "--teams-url", "https://outlook.office.com/webhook/x",
        "--salida", "reports/out.html",
        "--fail-on-critical",
    ])
    assert args.fuente == "ldap"
    assert args.exportar == "todos"
    assert args.slack and args.teams
    assert args.fail_on_critical


def test_demo_exporta_html_json_csv(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    salida = tmp_path / "reports" / "reporte.html"
    codigo = main(["--fuente", "demo", "--exportar", "todos", "--salida", str(salida)])
    assert codigo == 0
    assert salida.exists()
    html = salida.read_text(encoding="utf-8")
    assert "IAM Access Review" in html
    assert "ana.garcia" in html
    json_path = salida.with_suffix(".json")
    csv_path = salida.with_suffix(".csv")
    assert json_path.exists()
    assert csv_path.exists()
    datos = json.loads(json_path.read_text(encoding="utf-8"))
    assert datos["hallazgos"]
    assert "origen" in datos["hallazgos"][0]


def test_fail_on_critical_demo(tmp_path):
    salida = tmp_path / "r.html"
    codigo = main(["--fuente", "demo", "--salida", str(salida), "--fail-on-critical"])
    assert codigo == 2


def test_azure_sin_credenciales_falla(monkeypatch, tmp_path):
    monkeypatch.delenv("AZURE_TENANT_ID", raising=False)
    monkeypatch.delenv("AZURE_CLIENT_ID", raising=False)
    monkeypatch.delenv("AZURE_CLIENT_SECRET", raising=False)
    codigo = main(["--fuente", "azure", "--salida", str(tmp_path / "a.html")])
    assert codigo == 1


def test_alerta_fallida_hace_fallar_cli(tmp_path, monkeypatch):
    class FakeSlack:
        def __init__(self, webhook_url=None):
            pass

        def enviar(self, analizador):
            return False

    monkeypatch.setattr("src.alertas.ClienteSlack", FakeSlack)
    codigo = main([
        "--fuente", "demo",
        "--salida", str(tmp_path / "r.html"),
        "--slack",
        "--slack-url", "https://hooks.slack.com/services/T/B/X",
    ])
    assert codigo == 1


def test_fallo_slack_no_omite_teams(tmp_path, monkeypatch):
    llamados = []

    class FakeSlack:
        def __init__(self, webhook_url=None):
            pass

        def enviar(self, analizador):
            llamados.append("slack")
            return False

    class FakeTeams:
        def __init__(self, webhook_url=None):
            pass

        def enviar(self, analizador):
            llamados.append("teams")
            return True

    monkeypatch.setattr("src.alertas.ClienteSlack", FakeSlack)
    monkeypatch.setattr("src.alertas.ClienteTeams", FakeTeams)
    codigo = main([
        "--fuente", "demo",
        "--salida", str(tmp_path / "r.html"),
        "--slack",
        "--teams",
        "--slack-url", "https://hooks.slack.com/services/T/B/X",
        "--teams-url", "https://outlook.office.com/webhook/x",
    ])
    assert llamados == ["slack", "teams"]
    assert codigo == 1


def test_aws_import_roto_corregido():
    import src.aws_connector as aws
    assert aws.Usuario.__module__.endswith("iam_analyzer")
    fuente = Path("src/aws_connector.py").read_text(encoding="utf-8")
    assert "from src.iam_analyzer import" in fuente
    assert "from iam_analyzer import" not in fuente
