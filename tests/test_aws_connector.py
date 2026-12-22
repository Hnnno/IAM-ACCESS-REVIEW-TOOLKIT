from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

from botocore.exceptions import ClientError
from src.aws_connector import ConectorAWSIAM, documento_es_privilegiado


def _client_error(codigo: str) -> ClientError:
    return ClientError({"Error": {"Code": codigo, "Message": codigo}}, "Op")


def test_import_usa_paquete_src():
    from src.iam_analyzer import Usuario
    assert Usuario.__module__ == "src.iam_analyzer"


def test_documento_privilegiado_wildcard():
    assert documento_es_privilegiado({
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
    })
    assert documento_es_privilegiado({
        "Statement": {"Effect": "Allow", "Action": "iam:*", "Resource": "*"}
    })
    assert not documento_es_privilegiado({
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]
    })
    assert not documento_es_privilegiado({
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]
    })


def _iam_mock():
    iam = MagicMock()
    iam.get_paginator.return_value.paginate.return_value = [{
        "Users": [{
            "UserName": "alice",
            "UserId": "AIDALICE",
            "CreateDate": datetime(2020, 1, 1, tzinfo=timezone.utc),
        }]
    }]
    iam.generate_credential_report.return_value = {}
    csv_report = (
        "user,password_enabled,password_last_used,password_last_changed,mfa_active\n"
        "alice,true,2024-01-01T00:00:00Z,2023-01-01T00:00:00Z,false\n"
    )
    iam.get_credential_report.return_value = {"Content": csv_report.encode("utf-8")}
    iam.list_access_keys.return_value = {
        "AccessKeyMetadata": [{
            "AccessKeyId": "AKIAEXAMPLEKEY01",
            "Status": "Active",
            "CreateDate": datetime(2023, 1, 1, tzinfo=timezone.utc),
        }]
    }
    iam.get_access_key_last_used.return_value = {
        "AccessKeyLastUsed": {
            "LastUsedDate": datetime(2024, 6, 1, tzinfo=timezone.utc),
            "ServiceName": "s3",
        }
    }
    iam.list_attached_user_policies.return_value = {
        "AttachedPolicies": [{
            "PolicyName": "AdministratorAccess",
            "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
        }]
    }
    iam.list_user_policies.return_value = {"PolicyNames": ["inline-admin"]}
    iam.get_user_policy.return_value = {
        "PolicyDocument": {
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
        }
    }
    iam.list_groups_for_user.return_value = {"Groups": [{"GroupName": "ops"}]}
    iam.list_attached_group_policies.return_value = {
        "AttachedPolicies": [{
            "PolicyName": "CustomAdmin",
            "PolicyArn": "arn:aws:iam::123:policy/CustomAdmin",
        }]
    }
    iam.get_policy.return_value = {"Policy": {"DefaultVersionId": "v1"}}
    iam.get_policy_version.return_value = {
        "PolicyVersion": {
            "Document": {
                "Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}]
            }
        }
    }
    iam.list_group_policies.return_value = {"PolicyNames": []}
    iam.list_mfa_devices.return_value = {"MFADevices": []}
    return iam


@patch("src.aws_connector.boto3.Session")
def test_aws_detecta_privilegios_consola_y_password(session_cls):
    session = MagicMock()
    session.client.return_value = _iam_mock()
    session_cls.return_value = session

    usuarios, fallos = ConectorAWSIAM().obtener_usuarios()
    assert len(usuarios) == 1
    u = usuarios[0]
    assert u.tiene_consola is True
    assert u.mfa_activo is False
    assert u.privilegiado is True
    assert u.password_ultima_rotacion is not None
    assert u.password_ultima_rotacion.year == 2023
    assert u.ultimo_acceso is not None
    assert u.access_keys[0].ultimo_uso is not None
    assert u.ultimo_acceso.tzinfo is not None
    # list_access_keys una sola vez por usuario
    assert session.client.return_value.list_access_keys.call_count == 1
    assert fallos == [] or isinstance(fallos, list)


@patch("src.aws_connector.boto3.Session")
def test_aws_mfa_fallido_devuelve_none(session_cls):
    iam = _iam_mock()
    iam.get_credential_report.side_effect = _client_error("AccessDenied")
    iam.generate_credential_report.side_effect = _client_error("AccessDenied")
    iam.get_login_profile.return_value = {"LoginProfile": {"UserName": "alice"}}
    iam.list_mfa_devices.side_effect = _client_error("AccessDenied")
    session = MagicMock()
    session.client.return_value = iam
    session_cls.return_value = session

    usuarios, fallos = ConectorAWSIAM().obtener_usuarios()
    assert usuarios[0].mfa_activo is None
    assert any(f.control == "mfa" for f in fallos)


@patch("src.aws_connector.boto3.Session")
def test_aws_no_usa_fecha_creacion_key_como_ultimo_acceso(session_cls):
    iam = _iam_mock()
    iam.get_credential_report.return_value = {
        "Content": (
            "user,password_enabled,password_last_used,password_last_changed,mfa_active\n"
            "alice,false,N/A,N/A,false\n"
        ).encode("utf-8")
    }
    iam.get_access_key_last_used.side_effect = _client_error("AccessDenied")
    session = MagicMock()
    session.client.return_value = iam
    session_cls.return_value = session

    usuarios, fallos = ConectorAWSIAM().obtener_usuarios()
    u = usuarios[0]
    assert u.access_keys[0].ultimo_uso is None
    assert u.ultimo_acceso is None
    assert u.ultimo_acceso_auditable is False
    assert any(f.control in {"ultimo_acceso", "access_key_last_used"} for f in fallos)


@patch("src.aws_connector.boto3.Session")
def test_aws_politica_custom_privilegiada_marca_admin(session_cls):
    iam = _iam_mock()
    iam.list_attached_user_policies.return_value = {
        "AttachedPolicies": [{
            "PolicyName": "CustomAdmin",
            "PolicyArn": "arn:aws:iam::123:policy/CustomAdmin",
        }]
    }
    iam.list_user_policies.return_value = {"PolicyNames": ["inline-admin"]}
    iam.get_user_policy.return_value = {
        "PolicyDocument": {
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
        }
    }
    iam.list_groups_for_user.return_value = {"Groups": []}
    session = MagicMock()
    session.client.return_value = iam
    session_cls.return_value = session

    usuarios, _fallos = ConectorAWSIAM().obtener_usuarios()
    roles = [r.lower() for r in usuarios[0].roles]
    assert usuarios[0].privilegiado is True
    assert "customadmin" in roles
    assert "inline-admin" in roles
    assert "admin" not in roles


@patch("src.aws_connector.boto3.Session")
def test_aws_list_access_keys_fallido_no_marca_nunca_inicio(session_cls):
    iam = _iam_mock()
    iam.get_credential_report.return_value = {
        "Content": (
            "user,password_enabled,password_last_used,password_last_changed,mfa_active\n"
            "alice,true,N/A,N/A,false\n"
        ).encode("utf-8")
    }
    iam.list_access_keys.side_effect = _client_error("AccessDenied")
    session = MagicMock()
    session.client.return_value = iam
    session_cls.return_value = session

    usuarios, fallos = ConectorAWSIAM().obtener_usuarios()
    assert usuarios[0].ultimo_acceso is None
    assert usuarios[0].ultimo_acceso_auditable is False
    assert any(f.control in {"access_keys", "ultimo_acceso"} for f in fallos)


@patch("src.aws_connector.boto3.Session")
def test_aws_login_profile_desconocido_no_omite_mfa(session_cls):
    iam = _iam_mock()
    iam.generate_credential_report.side_effect = _client_error("AccessDenied")
    iam.get_credential_report.side_effect = _client_error("AccessDenied")
    iam.get_login_profile.side_effect = _client_error("AccessDenied")
    iam.list_mfa_devices.return_value = {"MFADevices": []}
    session = MagicMock()
    session.client.return_value = iam
    session_cls.return_value = session

    usuarios, fallos = ConectorAWSIAM().obtener_usuarios()
    assert usuarios[0].consola_determinada is False
    assert usuarios[0].mfa_activo is False
    assert any(f.control == "tiene_consola" for f in fallos)
