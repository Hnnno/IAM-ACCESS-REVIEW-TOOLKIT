"""
Conector AWS IAM — extrae usuarios, roles y políticas via boto3.
Requiere: pip install boto3
Credenciales: perfil ~/.aws/credentials o variables AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY
"""

from __future__ import annotations

import csv
import io
import json
import logging
import time
import urllib.parse
from datetime import datetime
from typing import Optional

try:
    import boto3
    from botocore.exceptions import ClientError, NoCredentialsError
    BOTO3_DISPONIBLE = True
except ImportError:
    BOTO3_DISPONIBLE = False

from src.iam_analyzer import AccessKey, ControlNoAuditado, Usuario, asegurar_utc

logger = logging.getLogger(__name__)

_NOMBRES_POLITICAS_PELIGROSAS = {
    "AdministratorAccess",
    "IAMFullAccess",
    "PowerUserAccess",
}


def _a_utc(valor: Optional[datetime]) -> Optional[datetime]:
    return asegurar_utc(valor)


def _lista(valor) -> list:
    if valor is None:
        return []
    if isinstance(valor, list):
        return valor
    return [valor]


def documento_es_privilegiado(documento) -> bool:
    """True si un documento IAM permite Action '*' o 'iam:*' sobre Resource '*'."""
    if documento is None:
        return False
    if isinstance(documento, str):
        texto = urllib.parse.unquote(documento)
        try:
            documento = json.loads(texto)
        except json.JSONDecodeError:
            return False
    statements = documento.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for stmt in statements:
        if not isinstance(stmt, dict):
            continue
        if stmt.get("Effect") != "Allow":
            continue
        acciones = [str(a).lower() for a in _lista(stmt.get("Action"))]
        recursos = [str(r) for r in _lista(stmt.get("Resource"))]
        if "*" not in recursos:
            continue
        if any(a in ("*", "iam:*") for a in acciones):
            return True
    return False


def _parsear_fecha_reporte(valor: Optional[str]) -> Optional[datetime]:
    if not valor or valor in {"N/A", "no_information", "not_supported", "NaN"}:
        return None
    try:
        if valor.endswith("Z"):
            valor = valor[:-1] + "+00:00"
        return asegurar_utc(datetime.fromisoformat(valor))
    except ValueError:
        return None


class ConectorAWSIAM:

    POLITICAS_PELIGROSAS = {
        "arn:aws:iam::aws:policy/AdministratorAccess",
        "arn:aws:iam::aws:policy/IAMFullAccess",
        "arn:aws:iam::aws:policy/PowerUserAccess",
    }

    def __init__(self, perfil: Optional[str] = None, region: str = "us-east-1"):
        if not BOTO3_DISPONIBLE:
            raise ImportError("boto3 no instalado. Ejecuta: pip install boto3")
        sesion = boto3.Session(profile_name=perfil, region_name=region)
        self.iam = sesion.client("iam")
        self._credential_report: dict[str, dict] = {}

    def obtener_usuarios(self) -> tuple[list[Usuario], list[ControlNoAuditado]]:
        """
        Retorna (usuarios, controles_fallidos).
        Los controles_fallidos registran qué datos no pudieron recuperarse y por qué.
        """
        usuarios: list[Usuario] = []
        controles_fallidos: list[ControlNoAuditado] = []

        self._credential_report = self._cargar_credential_report(controles_fallidos)

        try:
            paginator = self.iam.get_paginator("list_users")
            for pagina in paginator.paginate():
                for raw in pagina["Users"]:
                    usuario, fallos = self._construir_usuario(raw)
                    usuarios.append(usuario)
                    controles_fallidos.extend(fallos)
        except NoCredentialsError:
            raise RuntimeError("Credenciales AWS no configuradas.")
        except ClientError as e:
            raise RuntimeError(f"Error AWS IAM: {e.response['Error']['Message']}") from e

        return usuarios, controles_fallidos

    def _cargar_credential_report(
        self, fallos: list[ControlNoAuditado]
    ) -> dict[str, dict]:
        try:
            self.iam.generate_credential_report()
            contenido = None
            for _ in range(12):
                try:
                    resp = self.iam.get_credential_report()
                    contenido = resp.get("Content")
                    break
                except ClientError as e:
                    codigo = e.response["Error"]["Code"]
                    if codigo in {"ReportInProgress", "ReportNotPresent", "CredentialReportNotReadyException"}:
                        time.sleep(1)
                        continue
                    raise
            if not contenido:
                fallos.append(ControlNoAuditado(
                    usuario_id="*",
                    control="credential_report",
                    motivo="No se pudo obtener el credential report de IAM.",
                ))
                return {}
            if isinstance(contenido, bytes):
                texto = contenido.decode("utf-8")
            else:
                texto = str(contenido)
            reader = csv.DictReader(io.StringIO(texto))
            return {fila["user"]: fila for fila in reader if fila.get("user")}
        except ClientError as e:
            motivo = e.response["Error"]["Code"]
            logger.warning("No se pudo obtener credential report: %s", motivo)
            fallos.append(ControlNoAuditado(
                usuario_id="*",
                control="credential_report",
                motivo=f"Sin permiso para leer credential report: {motivo}.",
            ))
            return {}

    def _construir_usuario(self, raw: dict) -> tuple[Usuario, list[ControlNoAuditado]]:
        nombre = raw["UserName"]
        user_id = raw["UserId"]
        fallos: list[ControlNoAuditado] = []
        reporte = self._credential_report.get(nombre, {})
        self._usuario_privilegiado = False

        access_keys, fallo = self._obtener_access_keys(nombre, user_id)
        keys_listadas = fallo is None or fallo.control != "access_keys"
        if fallo:
            fallos.append(fallo)

        ultimo_acceso, auditable, fallo = self._obtener_ultimo_acceso(
            nombre, user_id, raw, access_keys, reporte, keys_listadas
        )
        if fallo:
            fallos.append(fallo)

        roles, fallos_roles = self._obtener_roles_efectivos(nombre, user_id)
        fallos.extend(fallos_roles)

        permisos_directos, roles_inline, fallos_inline = self._obtener_permisos_directos(
            nombre, user_id
        )
        fallos.extend(fallos_inline)
        roles.extend(roles_inline)

        grupos, roles_grupo, fallos_grupos = self._obtener_grupos(nombre, user_id)
        fallos.extend(fallos_grupos)
        roles.extend(roles_grupo)

        tiene_consola, consola_determinada, fallo = self._tiene_consola(nombre, user_id, reporte)
        if fallo:
            fallos.append(fallo)

        mfa_activo, fallo = self._tiene_mfa(nombre, user_id, reporte, tiene_consola)
        if fallo:
            fallos.append(fallo)

        password_rotacion = self._obtener_password_rotacion(reporte)

        prefijos_svc = {"svc-", "srv-", "bot-", "ci-", "sa-", "service-", "system-"}
        es_servicio = any(nombre.lower().startswith(p) for p in prefijos_svc)

        privilegiado = self._usuario_privilegiado or any(
            self._rol_es_admin(r) or r.lower() == "admin" for r in roles
        )

        return Usuario(
            id=user_id,
            nombre=nombre,
            email=nombre,
            roles=roles,
            mfa_activo=mfa_activo,
            ultimo_acceso=ultimo_acceso,
            activo=True,
            permisos_directos=permisos_directos,
            grupos=grupos,
            access_keys=access_keys,
            password_ultima_rotacion=password_rotacion,
            tiene_consola=tiene_consola,
            consola_determinada=consola_determinada,
            es_cuenta_servicio=es_servicio,
            ultimo_acceso_auditable=auditable,
            privilegiado=privilegiado,
        ), fallos

    def _rol_es_admin(self, rol: str) -> bool:
        texto = rol.lower().strip()
        if texto == "admin":
            return True
        if "] " in texto:
            texto = texto.split("] ", 1)[-1].strip()
        return texto in {n.lower() for n in _NOMBRES_POLITICAS_PELIGROSAS} or texto == "admin"

    def _obtener_password_rotacion(self, reporte: dict) -> Optional[datetime]:
        if not reporte:
            return None
        return _parsear_fecha_reporte(reporte.get("password_last_changed"))

    def _tiene_consola(
        self, nombre: str, user_id: str, reporte: dict
    ) -> tuple[bool, bool, Optional[ControlNoAuditado]]:
        password_enabled = (reporte.get("password_enabled") or "").lower()
        if password_enabled in {"true", "false"}:
            return password_enabled == "true", True, None
        try:
            self.iam.get_login_profile(UserName=nombre)
            return True, True, None
        except ClientError as e:
            codigo = e.response["Error"]["Code"]
            if codigo == "NoSuchEntity":
                return False, True, None
            logger.warning("No se pudo consultar login profile de %s: %s", nombre, codigo)
            return False, False, ControlNoAuditado(
                usuario_id=user_id,
                control="tiene_consola",
                motivo=f"No se pudo determinar acceso a consola: {codigo}.",
            )

    def _obtener_ultimo_acceso(
        self,
        nombre: str,
        user_id: str,
        raw: dict,
        access_keys: list[AccessKey],
        reporte: dict,
        keys_listadas: bool,
    ) -> tuple[Optional[datetime], bool, Optional[ControlNoAuditado]]:
        fechas: list[datetime] = []

        password_last_used = _parsear_fecha_reporte(reporte.get("password_last_used"))
        if password_last_used:
            fechas.append(password_last_used)
        elif "PasswordLastUsed" in raw:
            fechas.append(_a_utc(raw["PasswordLastUsed"]))

        fallo_keys = not keys_listadas
        for key in access_keys:
            if key.ultimo_uso is not None:
                fechas.append(asegurar_utc(key.ultimo_uso))
            elif key.activa and not key.ultimo_uso_auditable:
                fallo_keys = True

        ultimo = max(fechas) if fechas else None
        if fallo_keys:
            return ultimo, False, ControlNoAuditado(
                usuario_id=user_id,
                control="ultimo_acceso",
                motivo=(
                    "No se pudo inspeccionar por completo la actividad de access keys; "
                    "el último acceso no se considera auditado."
                ),
            )
        return ultimo, True, None

    def _marcar_privilegio(self, roles: list[str], etiqueta: str) -> None:
        roles.append(etiqueta)
        self._usuario_privilegiado = True

    def _obtener_roles_efectivos(
        self, nombre: str, user_id: str
    ) -> tuple[list[str], list[ControlNoAuditado]]:
        roles: list[str] = []
        fallos: list[ControlNoAuditado] = []
        try:
            resp = self.iam.list_attached_user_policies(UserName=nombre)
            for p in resp.get("AttachedPolicies", []):
                roles_p, fallos_p = self._evaluar_politica_adjunta(p, origen=None, user_id=user_id)
                roles.extend(roles_p)
                fallos.extend(fallos_p)
            return roles, fallos
        except ClientError as e:
            motivo = e.response["Error"]["Code"]
            logger.warning("No se pudieron listar políticas de %s: %s", nombre, motivo)
            fallos.append(ControlNoAuditado(
                usuario_id=user_id,
                control="politicas_adjuntas",
                motivo=f"Sin permiso para listar políticas: {motivo}. "
                       "El reporte de privilegios puede estar incompleto.",
            ))
            return roles, fallos

    def _evaluar_politica_adjunta(
        self, politica: dict, origen: Optional[str], user_id: str
    ) -> tuple[list[str], list[ControlNoAuditado]]:
        roles: list[str] = []
        fallos: list[ControlNoAuditado] = []
        arn = politica.get("PolicyArn", "")
        nombre = politica.get("PolicyName", "")
        etiqueta = f"[via {origen}] {nombre}" if origen else nombre

        if arn in self.POLITICAS_PELIGROSAS or nombre in _NOMBRES_POLITICAS_PELIGROSAS:
            self._marcar_privilegio(roles, etiqueta)
            return roles, fallos

        # Customer-managed: inspeccionar el documento de la versión por defecto
        if arn and not arn.startswith("arn:aws:iam::aws:policy/"):
            try:
                meta = self.iam.get_policy(PolicyArn=arn)["Policy"]
                version_id = meta["DefaultVersionId"]
                version = self.iam.get_policy_version(PolicyArn=arn, VersionId=version_id)
                documento = version["PolicyVersion"]["Document"]
                if documento_es_privilegiado(documento):
                    self._marcar_privilegio(roles, etiqueta)
            except ClientError as e:
                codigo = e.response["Error"]["Code"]
                logger.warning(
                    "No se pudo inspeccionar política customer-managed %s: %s",
                    arn,
                    codigo,
                )
                fallos.append(ControlNoAuditado(
                    usuario_id=user_id,
                    control="politica_customer_managed",
                    motivo=f"No se pudo inspeccionar {arn}: {codigo}.",
                ))
        return roles, fallos

    def _obtener_permisos_directos(
        self, nombre: str, user_id: str
    ) -> tuple[list[str], list[str], list[ControlNoAuditado]]:
        fallos: list[ControlNoAuditado] = []
        try:
            resp = self.iam.list_user_policies(UserName=nombre)
            nombres = resp.get("PolicyNames", [])
            roles: list[str] = []
            for policy_name in nombres:
                try:
                    detalle = self.iam.get_user_policy(UserName=nombre, PolicyName=policy_name)
                    if documento_es_privilegiado(detalle.get("PolicyDocument")):
                        self._marcar_privilegio(roles, policy_name)
                except ClientError as e:
                    codigo = e.response["Error"]["Code"]
                    logger.warning(
                        "No se pudo leer política inline %s de %s: %s",
                        policy_name, nombre, codigo,
                    )
                    fallos.append(ControlNoAuditado(
                        usuario_id=user_id,
                        control="permisos_inline",
                        motivo=f"No se pudo leer la política inline {policy_name}: {codigo}.",
                    ))
            return nombres, roles, fallos
        except ClientError as e:
            motivo = e.response["Error"]["Code"]
            logger.warning("No se pudieron listar permisos inline de %s: %s", nombre, motivo)
            fallos.append(ControlNoAuditado(
                usuario_id=user_id,
                control="permisos_inline",
                motivo=f"Sin permiso para listar políticas inline: {motivo}.",
            ))
            return [], [], fallos

    def _obtener_grupos(
        self, nombre: str, user_id: str
    ) -> tuple[list[str], list[str], list[ControlNoAuditado]]:
        fallos: list[ControlNoAuditado] = []
        try:
            resp = self.iam.list_groups_for_user(UserName=nombre)
            grupos = [g["GroupName"] for g in resp.get("Groups", [])]
            roles: list[str] = []
            for grupo in grupos:
                try:
                    adjuntas = self.iam.list_attached_group_policies(
                        GroupName=grupo
                    ).get("AttachedPolicies", [])
                    for p in adjuntas:
                        roles_p, fallos_p = self._evaluar_politica_adjunta(
                            p, origen=grupo, user_id=user_id
                        )
                        roles.extend(roles_p)
                        fallos.extend(fallos_p)

                    inline = self.iam.list_group_policies(GroupName=grupo).get("PolicyNames", [])
                    for policy_name in inline:
                        try:
                            detalle = self.iam.get_group_policy(
                                GroupName=grupo, PolicyName=policy_name
                            )
                            if documento_es_privilegiado(detalle.get("PolicyDocument")):
                                self._marcar_privilegio(roles, f"[via {grupo}] {policy_name}")
                        except ClientError as e:
                            codigo = e.response["Error"]["Code"]
                            logger.warning(
                                "No se pudo leer política inline %s del grupo %s: %s",
                                policy_name, grupo, codigo,
                            )
                            fallos.append(ControlNoAuditado(
                                usuario_id=user_id,
                                control="politicas_grupo",
                                motivo=(
                                    f"No se pudo leer la política inline {policy_name} "
                                    f"del grupo {grupo}: {codigo}."
                                ),
                            ))
                except ClientError as e:
                    codigo = e.response["Error"]["Code"]
                    logger.warning(
                        "No se pudieron inspeccionar políticas del grupo %s: %s",
                        grupo, codigo,
                    )
                    fallos.append(ControlNoAuditado(
                        usuario_id=user_id,
                        control="politicas_grupo",
                        motivo=f"No se pudieron inspeccionar políticas del grupo {grupo}: {codigo}.",
                    ))
            return grupos, roles, fallos
        except ClientError as e:
            motivo = e.response["Error"]["Code"]
            logger.warning("No se pudieron listar grupos de %s: %s", nombre, motivo)
            fallos.append(ControlNoAuditado(
                usuario_id=user_id,
                control="grupos",
                motivo=f"Sin permiso para listar grupos: {motivo}.",
            ))
            return [], [], fallos

    def _tiene_mfa(
        self,
        nombre: str,
        user_id: str,
        reporte: dict,
        tiene_consola: bool,
    ) -> tuple[Optional[bool], Optional[ControlNoAuditado]]:
        mfa_report = (reporte.get("mfa_active") or "").lower()
        if mfa_report in {"true", "false"}:
            return mfa_report == "true", None

        try:
            resp = self.iam.list_mfa_devices(UserName=nombre)
            return len(resp.get("MFADevices", [])) > 0, None
        except ClientError as e:
            motivo = e.response["Error"]["Code"]
            logger.warning("No se pudo verificar MFA de %s: %s", nombre, motivo)
            return None, ControlNoAuditado(
                usuario_id=user_id,
                control="mfa",
                motivo=f"Sin permiso para listar dispositivos MFA: {motivo}. "
                       "El estado de MFA no pudo auditarse.",
            )

    def _obtener_access_keys(
        self, nombre: str, user_id: str
    ) -> tuple[list[AccessKey], Optional[ControlNoAuditado]]:
        try:
            resp = self.iam.list_access_keys(UserName=nombre)
            keys = []
            fallos_uso = []
            for k in resp.get("AccessKeyMetadata", []):
                kid = k["AccessKeyId"]
                ultimo_uso = None
                servicio = None
                uso_fallido = False
                try:
                    uso = self.iam.get_access_key_last_used(AccessKeyId=kid)
                    info = uso.get("AccessKeyLastUsed", {})
                    if "LastUsedDate" in info:
                        ultimo_uso = _a_utc(info["LastUsedDate"])
                    servicio = info.get("ServiceName")
                    if servicio == "N/A":
                        servicio = None
                except ClientError as e:
                    uso_fallido = True
                    codigo = e.response["Error"]["Code"]
                    logger.warning(
                        "No se pudo obtener último uso de access key %s de %s: %s",
                        kid, nombre, codigo,
                    )
                    fallos_uso.append(codigo)

                keys.append(AccessKey(
                    key_id=kid,
                    activa=k["Status"] == "Active",
                    creada=_a_utc(k["CreateDate"]),
                    ultimo_uso=ultimo_uso,
                    servicio_ultimo_uso=servicio,
                    ultimo_uso_auditable=not uso_fallido,
                ))

            fallo = None
            if fallos_uso:
                fallo = ControlNoAuditado(
                    usuario_id=user_id,
                    control="access_key_last_used",
                    motivo=(
                        "No se pudo consultar get_access_key_last_used: "
                        + ", ".join(sorted(set(fallos_uso)))
                    ),
                )
            return keys, fallo
        except ClientError as e:
            motivo = e.response["Error"]["Code"]
            logger.warning("No se pudieron listar access keys de %s: %s", nombre, motivo)
            return [], ControlNoAuditado(
                usuario_id=user_id,
                control="access_keys",
                motivo=f"Sin permiso para listar access keys: {motivo}. "
                       "La auditoría de rotación de keys no pudo ejecutarse.",
            )
