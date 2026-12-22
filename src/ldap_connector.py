"""
Conector LDAP / Active Directory — extrae usuarios via ldap3.
Requiere: pip install ldap3

Configuración mínima:
  LDAP_HOST     servidor AD (ej: "dc01.corp.local" o "ldap://192.168.1.10")
  LDAP_USER     cuenta de lectura (ej: "corp\\auditor" o "auditor@corp.local")
  LDAP_PASSWORD contraseña
  LDAP_BASE_DN  base de búsqueda (ej: "DC=corp,DC=local")

Variables de entorno opcionales:
  LDAP_PORT       (por defecto 636 con LDAPS, 389 con StartTLS)
  LDAP_USE_SSL    "false" para desactivar LDAPS (por defecto true)
  LDAP_START_TLS  "true" para usar StartTLS en lugar de LDAPS
  LDAP_TLS_VALIDATE "false" para no validar el certificado (no recomendado)
"""

from __future__ import annotations

import logging
import os
import ssl
from datetime import datetime, timedelta, timezone
from typing import Optional

try:
    from ldap3 import (
        ALL,
        AUTO_BIND_NO_TLS,
        AUTO_BIND_TLS_BEFORE_BIND,
        NTLM,
        SUBTREE,
        Connection,
        Server,
        Tls,
    )
    from ldap3.core.exceptions import LDAPBindError, LDAPException
    from ldap3.utils.conv import escape_filter_chars
    LDAP3_DISPONIBLE = True
except ImportError:
    LDAP3_DISPONIBLE = False

from src.iam_analyzer import ControlNoAuditado, Usuario, asegurar_utc

logger = logging.getLogger(__name__)

# Atributos AD a recuperar por usuario
_ATRIBUTOS = [
    "objectGUID",
    "sAMAccountName",
    "userPrincipalName",
    "displayName",
    "userAccountControl",
    "lastLogonTimestamp",
    "pwdLastSet",
    "memberOf",
    "adminCount",
    "servicePrincipalName",
    "distinguishedName",
    "msDS-User-Account-Control-Computed",
]

# Flags de userAccountControl relevantes
_UAC_DISABLED           = 0x0002

# LDAP_MATCHING_RULE_IN_CHAIN — membresía transitiva en AD
_MATCHING_RULE_IN_CHAIN = "1.2.840.113556.1.4.1941"

# Grupos privilegiados (nombres en minúsculas), incluyendo variantes en español
_GRUPOS_PRIVILEGIADOS = {
    "domain admins",
    "enterprise admins",
    "schema admins",
    "administrators",
    "account operators",
    "backup operators",
    "server operators",
    "print operators",
    "group policy creator owners",
    "admins. del dominio",
    "administradores del dominio",
    "admins. de empresas",
    "administradores de empresas",
    "admins. de esquema",
    "administradores de esquema",
    "administradores",
    "operadores de cuentas",
    "operadores de copia",
    "operadores de copia de seguridad",
    "operadores de servidores",
    "operadores de impresión",
    "operadores de impresion",
    "propietarios creadores de directivas de grupo",
    "propietarios del creador de políticas de grupo",
}

# Windows FILETIME epoch (100-nanosecond intervals desde 1601-01-01)
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_FILETIME_NEVER = 0
_FILETIME_MAX = 9223372036854775807


def _filetime_a_datetime(filetime: int) -> Optional[datetime]:
    if not filetime or filetime in (_FILETIME_NEVER, _FILETIME_MAX):
        return None
    return _FILETIME_EPOCH + timedelta(microseconds=filetime // 10)


def ad_timestamp_a_datetime(valor) -> Optional[datetime]:
    """Convierte timestamps de AD que ldap3 puede devolver como datetime o int."""
    if valor is None or valor == "":
        return None
    if isinstance(valor, datetime):
        return asegurar_utc(valor)
    try:
        entero = int(valor)
    except (TypeError, ValueError):
        return None
    return _filetime_a_datetime(entero)


def _env_flag(nombre: str, default: bool) -> bool:
    raw = os.environ.get(nombre)
    if raw is None or raw == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "si", "sí"}


def _valor_attr(entrada, nombre: str):
    if isinstance(entrada, dict):
        attrs = entrada.get("attributes", entrada)
        valor = attrs.get(nombre)
        if isinstance(valor, list):
            return valor[0] if len(valor) == 1 else valor
        return valor
    attr = getattr(entrada, nombre, None)
    if attr is None:
        return None
    return getattr(attr, "value", attr)


def _dn_entrada(entrada) -> str:
    if isinstance(entrada, dict):
        return entrada.get("dn") or str(_valor_attr(entrada, "distinguishedName") or "")
    return getattr(entrada, "entry_dn", "") or str(_valor_attr(entrada, "distinguishedName") or "")


class ConectorLDAP:

    def __init__(
        self,
        host: Optional[str]     = None,
        user: Optional[str]     = None,
        password: Optional[str] = None,
        base_dn: Optional[str]  = None,
        port: Optional[int]     = None,
        use_ssl: Optional[bool] = None,
        start_tls: Optional[bool] = None,
        tls_validate: Optional[bool] = None,
    ):
        if not LDAP3_DISPONIBLE:
            raise ImportError("ldap3 no instalado. Ejecuta: pip install ldap3")

        faltantes = [
            nombre for nombre, valor in (
                ("LDAP_HOST", host or os.environ.get("LDAP_HOST")),
                ("LDAP_USER", user or os.environ.get("LDAP_USER")),
                ("LDAP_PASSWORD", password or os.environ.get("LDAP_PASSWORD")),
                ("LDAP_BASE_DN", base_dn or os.environ.get("LDAP_BASE_DN")),
            )
            if not valor
        ]
        if faltantes:
            raise RuntimeError(
                "Faltan variables de entorno LDAP: " + ", ".join(faltantes)
            )

        self.host     = host     or os.environ["LDAP_HOST"]
        self.user     = user     or os.environ["LDAP_USER"]
        self.password = password or os.environ["LDAP_PASSWORD"]
        self.base_dn  = base_dn  or os.environ["LDAP_BASE_DN"]
        self.start_tls = start_tls if start_tls is not None else _env_flag("LDAP_START_TLS", False)
        if use_ssl is None:
            # LDAPS por defecto, salvo que se pida StartTLS explícitamente
            self.use_ssl = False if self.start_tls else _env_flag("LDAP_USE_SSL", True)
        else:
            self.use_ssl = use_ssl
        self.tls_validate = (
            tls_validate if tls_validate is not None
            else _env_flag("LDAP_TLS_VALIDATE", True)
        )
        default_port = 636 if self.use_ssl else 389
        self.port = port or int(os.environ.get("LDAP_PORT", default_port))

    def obtener_usuarios(self) -> tuple[list[Usuario], list[ControlNoAuditado]]:
        """Retorna (usuarios, controles_fallidos)."""
        conn = None
        try:
            conn = self._conectar()
        except LDAPBindError as e:
            raise RuntimeError("Error de autenticación LDAP.") from e
        except LDAPException as e:
            raise RuntimeError(f"Error de conexión LDAP: {e}") from e

        usuarios: list[Usuario] = []
        controles_fallidos: list[ControlNoAuditado] = []

        try:
            entradas = self._buscar_usuarios(conn)
            for entrada in entradas:
                usuario, fallos = self._construir_usuario(conn, entrada)
                if usuario:
                    usuarios.append(usuario)
                controles_fallidos.extend(fallos)
        finally:
            if conn is not None:
                try:
                    conn.unbind()
                except LDAPException:
                    logger.warning("No se pudo cerrar la conexión LDAP limpiamente.")

        return usuarios, controles_fallidos

    def _tls(self) -> "Tls":
        validate = ssl.CERT_REQUIRED if self.tls_validate else ssl.CERT_NONE
        return Tls(validate=validate)

    def _conectar(self) -> "Connection":
        servidor = Server(
            self.host,
            port=self.port,
            use_ssl=self.use_ssl,
            get_info=ALL,
            tls=self._tls(),
        )
        auto_bind = AUTO_BIND_TLS_BEFORE_BIND if self.start_tls else AUTO_BIND_NO_TLS
        conn = Connection(
            servidor,
            user=self.user,
            password=self.password,
            authentication=NTLM,
            auto_bind=True if not self.start_tls else auto_bind,
        )
        if self.start_tls and not conn.tls_started:
            conn.start_tls()
        if not conn.bound:
            conn.bind()
        return conn

    def _buscar_usuarios(self, conn) -> list:
        resultados = []
        try:
            paginas = conn.extend.standard.paged_search(
                search_base=self.base_dn,
                search_filter="(&(objectClass=user)(objectCategory=person))",
                search_scope=SUBTREE,
                attributes=_ATRIBUTOS,
                paged_size=500,
                generator=True,
            )
            for item in paginas:
                if item.get("type") == "searchResEntry":
                    resultados.append(item)
        except LDAPException as e:
            logger.warning("paged_search falló (%s); se reintenta una búsqueda simple.", e)
            conn.search(
                search_base=self.base_dn,
                search_filter="(&(objectClass=user)(objectCategory=person))",
                search_scope=SUBTREE,
                attributes=_ATRIBUTOS,
            )
            resultados = list(conn.entries)
        return resultados

    def _construir_usuario(
        self, conn, entrada
    ) -> tuple[Optional[Usuario], list[ControlNoAuditado]]:
        fallos: list[ControlNoAuditado] = []

        try:
            sam = str(_valor_attr(entrada, "sAMAccountName"))
            uid = str(_valor_attr(entrada, "objectGUID"))
        except Exception:
            return None, []

        uac = int(_valor_attr(entrada, "userAccountControl") or 0)
        activo = not bool(uac & _UAC_DISABLED)

        display = _valor_attr(entrada, "displayName")
        email = str(_valor_attr(entrada, "userPrincipalName") or sam)
        nombre_legible = str(display or sam)

        ultimo_acceso, fallo = self._obtener_ultimo_acceso(entrada, uid)
        if fallo:
            fallos.append(fallo)

        pwd_raw = _valor_attr(entrada, "pwdLastSet")
        password_cambio_obligatorio = False
        try:
            if pwd_raw is not None and not isinstance(pwd_raw, datetime) and int(pwd_raw) == 0:
                password_cambio_obligatorio = True
        except (TypeError, ValueError):
            pass
        pwd_last_set = None if password_cambio_obligatorio else ad_timestamp_a_datetime(pwd_raw)

        grupos, fallo_grupos = self._obtener_grupos(conn, entrada, uid)
        if fallo_grupos:
            fallos.append(fallo_grupos)

        roles = self._detectar_roles_privilegiados(entrada, grupos)

        # Smart card obligatoria no es un criterio suficiente para afirmar MFA.
        # AD no expone de forma fiable el estado MFA via LDAP base.
        mfa_activo = None
        fallos.append(ControlNoAuditado(
            usuario_id=uid,
            control="mfa",
            motivo=(
                "LDAP/AD no permite determinar MFA de forma fiable. "
                "Smart card obligatoria no se usa como único criterio."
            ),
        ))

        tiene_spn = bool(_valor_attr(entrada, "servicePrincipalName"))
        es_servicio = tiene_spn or any(
            sam.lower().startswith(p)
            for p in {"svc", "srv", "bot", "sa-", "service", "system"}
        )

        return Usuario(
            id=uid,
            nombre=nombre_legible,
            email=email,
            roles=roles,
            mfa_activo=mfa_activo,
            ultimo_acceso=ultimo_acceso,
            activo=activo,
            permisos_directos=[],
            grupos=grupos,
            password_ultima_rotacion=pwd_last_set,
            tiene_consola=True,
            es_cuenta_servicio=es_servicio,
            password_cambio_obligatorio=password_cambio_obligatorio,
            ultimo_acceso_auditable=fallo is None,
        ), fallos

    def _obtener_ultimo_acceso(
        self, entrada, uid: str
    ) -> tuple[Optional[datetime], Optional[ControlNoAuditado]]:
        try:
            raw = _valor_attr(entrada, "lastLogonTimestamp")
            return ad_timestamp_a_datetime(raw), None
        except Exception as e:
            logger.warning("No se pudo leer lastLogonTimestamp de %s: %s", uid, e)
            return None, ControlNoAuditado(
                usuario_id=uid,
                control="ultimo_acceso",
                motivo=f"No se pudo leer lastLogonTimestamp: {e}",
            )

    def _obtener_grupos(
        self, conn, entrada, uid: str
    ) -> tuple[list[str], Optional[ControlNoAuditado]]:
        grupos = self._extraer_grupos_memberof(entrada)
        dn = _dn_entrada(entrada)
        if not dn:
            return grupos, None
        try:
            filtro = f"(member:{_MATCHING_RULE_IN_CHAIN}:={escape_filter_chars(dn)})"
            anidados = []
            paginas = conn.extend.standard.paged_search(
                search_base=self.base_dn,
                search_filter=filtro,
                search_scope=SUBTREE,
                attributes=["cn"],
                paged_size=500,
                generator=True,
            )
            for item in paginas:
                if item.get("type") != "searchResEntry":
                    continue
                cn = _valor_attr(item, "cn")
                if cn:
                    anidados.append(str(cn if not isinstance(cn, list) else cn[0]))
            # Unión preservando orden
            vistos = {g.lower() for g in grupos}
            for g in anidados:
                if g.lower() not in vistos:
                    grupos.append(g)
                    vistos.add(g.lower())
            return grupos, None
        except Exception as e:
            logger.warning("No se pudieron resolver grupos anidados de %s: %s", uid, e)
            return grupos, ControlNoAuditado(
                usuario_id=uid,
                control="grupos_anidados",
                motivo=f"No se pudo usar LDAP_MATCHING_RULE_IN_CHAIN: {e}",
            )

    def _extraer_grupos_memberof(self, entrada) -> list[str]:
        grupos = []
        raw = _valor_attr(entrada, "memberOf")
        if not raw:
            return grupos
        items = [raw] if isinstance(raw, str) else list(raw)
        for dn in items:
            partes = str(dn).split(",")
            if partes:
                cn = partes[0]
                if cn.lower().startswith("cn="):
                    cn = cn[3:]
                grupos.append(cn)
        return grupos

    def _detectar_roles_privilegiados(self, entrada, grupos: list[str]) -> list[str]:
        roles = []

        admin_count = int(_valor_attr(entrada, "adminCount") or 0)
        if admin_count == 1:
            roles.append("admin")

        for grupo in grupos:
            if grupo.lower() in _GRUPOS_PRIVILEGIADOS:
                roles.append(grupo)
                if "admin" not in [r.lower() for r in roles]:
                    roles.append("admin")

        return roles
