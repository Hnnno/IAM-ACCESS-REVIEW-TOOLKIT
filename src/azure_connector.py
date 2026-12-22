"""
Conector Azure AD / Entra ID — extrae usuarios via Microsoft Graph API.
Requiere: pip install requests msal
Configuración: App Registration en Azure con permisos:
  - User.Read.All
  - Directory.Read.All
  - UserAuthenticationMethod.Read.All
  - AuditLog.Read.All (para signInActivity)
"""

from __future__ import annotations

import logging
import os
import time
from datetime import datetime
from typing import Optional

try:
    import msal
    import requests
    MSAL_DISPONIBLE = True
except ImportError:
    MSAL_DISPONIBLE = False

from src.iam_analyzer import ControlNoAuditado, Usuario, asegurar_utc

logger = logging.getLogger(__name__)

GRAPH_BASE = "https://graph.microsoft.com/v1.0"
GRAPH_BETA = "https://graph.microsoft.com/beta"

ROLES_PRIVILEGIADOS_AZURE = {
    "Global Administrator",
    "Privileged Role Administrator",
    "User Administrator",
    "Application Administrator",
    "Cloud Application Administrator",
    "Exchange Administrator",
    "SharePoint Administrator",
    "Privileged Authentication Administrator",
    "Security Administrator",
    "Hybrid Identity Administrator",
}

_TIPOS_MFA = {
    "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod",
    "#microsoft.graph.phoneAuthenticationMethod",
    "#microsoft.graph.fido2AuthenticationMethod",
    "#microsoft.graph.windowsHelloForBusinessAuthenticationMethod",
    "#microsoft.graph.softwareOathAuthenticationMethod",
}

_MAX_REINTENTOS = 5


def _credenciales_desde_entorno(
    tenant_id: Optional[str],
    client_id: Optional[str],
    client_secret: Optional[str],
) -> tuple[str, str, str]:
    tenant_id = tenant_id or os.environ.get("AZURE_TENANT_ID")
    client_id = client_id or os.environ.get("AZURE_CLIENT_ID")
    client_secret = client_secret or os.environ.get("AZURE_CLIENT_SECRET")
    faltantes = [
        nombre
        for nombre, valor in (
            ("AZURE_TENANT_ID", tenant_id),
            ("AZURE_CLIENT_ID", client_id),
            ("AZURE_CLIENT_SECRET", client_secret),
        )
        if not valor
    ]
    if faltantes:
        raise RuntimeError(
            "Faltan credenciales de Azure: "
            + ", ".join(faltantes)
            + ". Definí AZURE_TENANT_ID, AZURE_CLIENT_ID y AZURE_CLIENT_SECRET "
            "en variables de entorno."
        )
    return tenant_id, client_id, client_secret


class ConectorAzureAD:

    def __init__(
        self,
        tenant_id: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
    ):
        if not MSAL_DISPONIBLE:
            raise ImportError("Dependencias faltantes. Ejecuta: pip install requests msal")

        tenant_id, client_id, client_secret = _credenciales_desde_entorno(
            tenant_id, client_id, client_secret
        )
        self.tenant_id = tenant_id
        self._token = self._autenticar(tenant_id, client_id, client_secret)
        self._headers = {"Authorization": f"Bearer {self._token}"}

    def _autenticar(self, tenant_id: str, client_id: str, client_secret: str) -> str:
        app = msal.ConfidentialClientApplication(
            client_id,
            authority=f"https://login.microsoftonline.com/{tenant_id}",
            client_credential=client_secret,
        )
        resultado = app.acquire_token_for_client(
            scopes=["https://graph.microsoft.com/.default"]
        )
        if "access_token" not in resultado:
            raise RuntimeError(f"Error de autenticación Azure: {resultado.get('error_description')}")
        return resultado["access_token"]

    def obtener_usuarios(self) -> tuple[list[Usuario], list[ControlNoAuditado]]:
        fallos: list[ControlNoAuditado] = []
        params = {
            "$select": "id,displayName,userPrincipalName,accountEnabled,signInActivity",
            "$top": "999",
        }
        try:
            usuarios_raw = self._paginar(f"{GRAPH_BASE}/users", params=params)
        except requests.HTTPError as e:
            status = e.response.status_code if e.response is not None else None
            # 403/401: falta permiso o licencia. 5xx u otros errores no deben
            # degradar el control de inactividad de todo el tenant.
            if status not in {401, 403}:
                raise
            logger.warning("No se pudo listar usuarios con signInActivity: %s", e)
            params["$select"] = "id,displayName,userPrincipalName,accountEnabled"
            usuarios_raw = self._paginar(f"{GRAPH_BASE}/users", params=params)
            fallos.append(ControlNoAuditado(
                usuario_id="*",
                control="signInActivity",
                motivo=(
                    "No se pudo consultar signInActivity. Suele faltar licencia Entra ID P1 "
                    "o el permiso AuditLog.Read.All."
                ),
            ))

        roles_por_usuario = self._mapear_roles_por_usuario()
        usuarios = []
        for raw in usuarios_raw:
            usuario, fallos_u = self._construir_usuario(
                raw, roles_por_usuario.get(raw["id"], [])
            )
            usuarios.append(usuario)
            fallos.extend(fallos_u)
        return usuarios, fallos

    def _construir_usuario(
        self, raw: dict, roles: list[str]
    ) -> tuple[Usuario, list[ControlNoAuditado]]:
        fallos: list[ControlNoAuditado] = []
        user_id = raw["id"]

        if "signInActivity" not in raw:
            ultimo_acceso = None
            auditable = False
            fallos.append(ControlNoAuditado(
                usuario_id=user_id,
                control="signInActivity",
                motivo=(
                    "La respuesta no incluye signInActivity. Suele faltar licencia "
                    "Entra ID P1 o el permiso AuditLog.Read.All."
                ),
            ))
        else:
            actividad = raw.get("signInActivity") or {}
            ultimo_acceso = self._parsear_fecha(actividad.get("lastSignInDateTime"))
            auditable = True

        mfa, fallo_mfa = self._tiene_mfa(user_id)
        if fallo_mfa:
            fallos.append(fallo_mfa)

        grupos, fallo_grupos = self._obtener_grupos(user_id)
        if fallo_grupos:
            fallos.append(fallo_grupos)

        roles_norm = list(roles)
        if any(r in ROLES_PRIVILEGIADOS_AZURE for r in roles_norm):
            if "admin" not in [r.lower() for r in roles_norm]:
                roles_norm.append("admin")

        return Usuario(
            id=user_id,
            nombre=raw.get("displayName", "") or raw.get("userPrincipalName", ""),
            email=raw.get("userPrincipalName", ""),
            roles=roles_norm,
            mfa_activo=mfa,
            ultimo_acceso=ultimo_acceso,
            activo=raw.get("accountEnabled", False),
            permisos_directos=[],
            grupos=grupos,
            ultimo_acceso_auditable=auditable,
            tiene_consola=True,
        ), fallos

    def _mapear_roles_por_usuario(self) -> dict[str, list[str]]:
        """Construye un mapa user_id → lista de roles asignados."""
        mapa: dict[str, list[str]] = {}
        roles_dir = self._paginar(f"{GRAPH_BASE}/directoryRoles")

        for rol in roles_dir:
            nombre_rol = rol.get("displayName", "")
            miembros = self._paginar(
                f"{GRAPH_BASE}/directoryRoles/{rol['id']}/members",
                params={"$select": "id"}
            )
            for miembro in miembros:
                uid = miembro["id"]
                mapa.setdefault(uid, []).append(nombre_rol)

        return mapa

    def _tiene_mfa(
        self, user_id: str
    ) -> tuple[Optional[bool], Optional[ControlNoAuditado]]:
        try:
            metodos = self._paginar(
                f"{GRAPH_BASE}/users/{user_id}/authentication/methods"
            )
            return any(m.get("@odata.type") in _TIPOS_MFA for m in metodos), None
        except requests.HTTPError as e:
            # Algunos tenants aún exponen métodos solo en beta
            try:
                metodos = self._paginar(
                    f"{GRAPH_BETA}/users/{user_id}/authentication/methods"
                )
                return any(m.get("@odata.type") in _TIPOS_MFA for m in metodos), None
            except (requests.RequestException, RuntimeError):
                motivo = str(e)
                logger.warning("No se pudo verificar MFA de %s: %s", user_id, motivo)
                return None, ControlNoAuditado(
                    usuario_id=user_id,
                    control="mfa",
                    motivo=f"No se pudieron listar métodos de autenticación: {motivo}",
                )
        except (requests.RequestException, RuntimeError) as e:
            logger.warning("No se pudo verificar MFA de %s: %s", user_id, e)
            return None, ControlNoAuditado(
                usuario_id=user_id,
                control="mfa",
                motivo=f"No se pudieron listar métodos de autenticación: {e}",
            )

    def _obtener_grupos(
        self, user_id: str
    ) -> tuple[list[str], Optional[ControlNoAuditado]]:
        try:
            grupos_raw = self._paginar(
                f"{GRAPH_BASE}/users/{user_id}/memberOf",
                params={"$select": "displayName"},
            )
            return [g.get("displayName", "") for g in grupos_raw], None
        except (requests.RequestException, RuntimeError) as e:
            logger.warning("No se pudieron listar grupos de %s: %s", user_id, e)
            return [], ControlNoAuditado(
                usuario_id=user_id,
                control="grupos",
                motivo=f"No se pudieron listar grupos: {e}",
            )

    def _request(self, url: str, params: Optional[dict] = None) -> requests.Response:
        ultimo_error: Optional[Exception] = None
        for intento in range(_MAX_REINTENTOS):
            try:
                resp = requests.get(
                    url, headers=self._headers, params=params, timeout=15
                )
            except requests.RequestException as e:
                ultimo_error = e
                time.sleep(min(2 ** intento, 16))
                continue

            if resp.status_code == 429:
                retry_after = resp.headers.get("Retry-After")
                try:
                    espera = float(retry_after) if retry_after else float(2 ** intento)
                except ValueError:
                    espera = float(2 ** intento)
                logger.warning("Azure Graph 429, reintento en %.1fs", espera)
                time.sleep(min(espera, 60))
                continue

            return resp

        if ultimo_error:
            raise ultimo_error
        raise requests.HTTPError(f"Azure Graph: se agotaron los reintentos para {url}")

    def _paginar(self, url: str, params: Optional[dict] = None) -> list[dict]:
        resultados = []
        while url:
            resp = self._request(url, params=params)
            resp.raise_for_status()
            datos = resp.json()
            resultados.extend(datos.get("value", []))
            url = datos.get("@odata.nextLink")
            params = None  # solo en la primera llamada
        return resultados

    @staticmethod
    def _parsear_fecha(fecha_str: Optional[str]) -> Optional[datetime]:
        if not fecha_str:
            return None
        try:
            return asegurar_utc(
                datetime.fromisoformat(fecha_str.replace("Z", "+00:00"))
            )
        except ValueError:
            return None
