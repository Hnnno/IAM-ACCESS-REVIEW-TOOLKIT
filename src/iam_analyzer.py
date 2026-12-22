"""
IAM Access Review Toolkit
Motor de análisis de identidades y accesos.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional


def ahora_utc() -> datetime:
    """Devuelve el instante actual en UTC, timezone-aware."""
    return datetime.now(timezone.utc)


def asegurar_utc(valor: Optional[datetime]) -> Optional[datetime]:
    """Normaliza un datetime a UTC timezone-aware. Los naive se interpretan como UTC."""
    if valor is None:
        return None
    if valor.tzinfo is None:
        return valor.replace(tzinfo=timezone.utc)
    return valor.astimezone(timezone.utc)


class Severidad(Enum):
    CRITICA = "CRÍTICA"
    ALTA    = "ALTA"
    MEDIA   = "MEDIA"
    BAJA    = "BAJA"


@dataclass
class AccessKey:
    key_id: str
    activa: bool
    creada: datetime
    ultimo_uso: Optional[datetime]
    servicio_ultimo_uso: Optional[str] = None
    ultimo_uso_auditable: bool = True


@dataclass
class Usuario:
    id: str
    nombre: str
    email: str
    roles: list[str]
    mfa_activo: Optional[bool]
    ultimo_acceso: Optional[datetime]
    activo: bool
    permisos_directos: list[str]       = field(default_factory=list)
    grupos: list[str]                  = field(default_factory=list)
    access_keys: list[AccessKey]       = field(default_factory=list)
    password_ultima_rotacion: Optional[datetime] = None
    tiene_consola: bool                = True
    # False cuando no se pudo determinar si la cuenta tiene acceso a consola
    consola_determinada: bool          = True
    es_cuenta_servicio: bool           = False
    # Campo libre para metadata adicional visible en el reporte
    notas_usuario: Optional[str]       = None
    # False cuando el proveedor no permitió determinar el último acceso
    ultimo_acceso_auditable: bool      = True
    # True cuando pwdLastSet == 0 (cambio obligatorio en el próximo inicio)
    password_cambio_obligatorio: bool  = False
    # Marca de privilegio detectada por el conector, sin inflar la lista de roles
    privilegiado: bool                 = False


@dataclass
class Hallazgo:
    severidad: Severidad
    categoria: str
    usuario_id: str
    descripcion: str
    recomendacion: str
    mitre_id: Optional[str] = None
    # Campos para entradas manuales
    origen: str            = "automatico"   # "automatico" | "manual"
    nota: Optional[str]    = None           # comentario libre del analista


@dataclass
class ControlNoAuditado:
    """Registra controles que no pudieron ejecutarse por falta de permisos."""
    usuario_id: str
    control: str
    motivo: str


class AnalizadorIAM:
    """Motor principal de análisis de accesos."""

    DIAS_INACTIVIDAD_UMBRAL  = 90
    DIAS_ROTACION_KEY        = 90
    DIAS_KEY_SIN_USO         = 45
    DIAS_ROTACION_PASSWORD   = 365
    ROLES_PRIVILEGIADOS      = {
        "admin", "superuser", "root", "owner", "god_mode",
        "administratoraccess", "poweruseraccess", "iamfullaccess",
        "global administrator", "privileged role administrator",
        "user administrator", "application administrator",
        "cloud application administrator", "exchange administrator",
        "sharepoint administrator", "privileged authentication administrator",
        "security administrator", "hybrid identity administrator",
        "domain admins", "enterprise admins", "schema admins",
        "administrators", "account operators", "backup operators",
        "admins. del dominio", "administradores del dominio",
        "admins. de empresas", "administradores de empresas",
        "admins. de esquema", "administradores de esquema",
        "administradores",
    }
    PREFIJOS_CUENTA_SERVICIO = {"svc-", "srv-", "bot-", "ci-", "sa-", "service-", "system-"}

    def __init__(self, usuarios: list[Usuario]):
        self.usuarios: list[Usuario]             = list(usuarios)
        self.hallazgos: list[Hallazgo]           = []
        self.controles_fallidos: list[ControlNoAuditado] = []

    # ── API pública para entradas manuales ────────────────────────────────────

    def agregar_usuario_manual(self, usuario: Usuario) -> None:
        """Añade un usuario que no viene de ningún conector."""
        self.usuarios.append(usuario)

    def agregar_hallazgo_manual(self, hallazgo: Hallazgo) -> None:
        """
        Registra un hallazgo identificado manualmente por el analista.
        El hallazgo debe tener origen='manual'.
        """
        hallazgo.origen = "manual"
        self.hallazgos.append(hallazgo)

    def agregar_nota(self, usuario_id: str, nota: str) -> None:
        """
        Agrega una nota a todos los hallazgos existentes de un usuario.
        Llamar después de ejecutar_auditoria().
        """
        for h in self.hallazgos:
            if h.usuario_id == usuario_id:
                h.nota = nota

    def registrar_control_fallido(self, control: ControlNoAuditado) -> None:
        self.controles_fallidos.append(control)

    # ── Análisis automático ───────────────────────────────────────────────────

    def ejecutar_auditoria(self) -> list[Hallazgo]:
        # Solo resetea los hallazgos automáticos; los manuales añadidos antes se preservan
        automaticos_previos = [h for h in self.hallazgos if h.origen == "manual"]
        self.hallazgos      = automaticos_previos
        self.controles_fallidos = []

        for usuario in self.usuarios:
            if not usuario.activo:
                self._verificar_cuenta_deshabilitada(usuario)
                continue
            self._verificar_mfa(usuario)
            self._verificar_inactividad(usuario)
            self._verificar_privilegios_excesivos(usuario)
            self._verificar_permisos_directos(usuario)
            self._verificar_roles_multiples(usuario)
            self._verificar_access_keys(usuario)
            self._verificar_rotacion_password(usuario)
            self._verificar_password_cambio_obligatorio(usuario)
            self._verificar_cuenta_servicio_interactiva(usuario)

        return self.hallazgos

    def _roles_privilegiados(self, usuario: Usuario) -> list[str]:
        peligrosos = []
        for rol in usuario.roles:
            if self._es_rol_privilegiado(rol):
                peligrosos.append(rol)
        return peligrosos

    def _es_rol_privilegiado(self, rol: str) -> bool:
        normalizado = rol.lower().strip()
        if normalizado in self.ROLES_PRIVILEGIADOS:
            return True
        # Roles reportados como "[via grupo] AdministratorAccess"
        if "] " in normalizado:
            resto = normalizado.split("] ", 1)[-1].strip()
            if resto in self.ROLES_PRIVILEGIADOS:
                return True
        return False

    def _es_privilegiado(self, usuario: Usuario) -> bool:
        return usuario.privilegiado or bool(self._roles_privilegiados(usuario))

    def _verificar_cuenta_deshabilitada(self, usuario: Usuario) -> None:
        keys_activas = [k for k in usuario.access_keys if k.activa]
        privilegiado = self._es_privilegiado(usuario)
        if not keys_activas and not privilegiado:
            return
        detalles = []
        if keys_activas:
            detalles.append(f"{len(keys_activas)} access key(s) activa(s)")
        if privilegiado:
            detalles.append("roles privilegiados")
        self.hallazgos.append(Hallazgo(
            severidad=Severidad.CRITICA if privilegiado else Severidad.ALTA,
            categoria="CUENTA_DESHABILITADA_CON_ACCESO",
            usuario_id=usuario.id,
            descripcion=(
                f"{usuario.email} está deshabilitada pero conserva "
                + " y ".join(detalles)
            ),
            recomendacion=(
                "Revocar access keys y privilegios residuales de cuentas deshabilitadas. "
                "Eliminar la cuenta si ya no es necesaria."
            ),
            mitre_id="T1078",
        ))

    def _verificar_mfa(self, usuario: Usuario) -> None:
        if usuario.mfa_activo is None:
            # El conector ya registró el control como no auditado.
            # No generar un falso positivo de "sin MFA".
            return
        # En AWS el MFA de consola es el control relevante; las cuentas solo-API
        # no tienen login interactivo. Si no se pudo determinar la consola,
        # el control queda no auditado para no inventar un hallazgo.
        if not usuario.consola_determinada:
            if usuario.mfa_activo is False:
                self.controles_fallidos.append(ControlNoAuditado(
                    usuario_id=usuario.id,
                    control="mfa",
                    motivo=(
                        "No se pudo determinar el acceso a consola; "
                        "el MFA no se evaluó para evitar un falso positivo."
                    ),
                ))
            return
        if not usuario.tiene_consola:
            return
        if not usuario.mfa_activo:
            privilegiado = self._es_privilegiado(usuario)
            self.hallazgos.append(Hallazgo(
                severidad=Severidad.CRITICA if privilegiado else Severidad.ALTA,
                categoria="MFA",
                usuario_id=usuario.id,
                descripcion=f"{usuario.email} no tiene MFA habilitado",
                recomendacion="Habilitar MFA inmediatamente. Forzar via política.",
                mitre_id="T1078",
            ))

    def _verificar_inactividad(self, usuario: Usuario) -> None:
        if not usuario.ultimo_acceso_auditable:
            # El conector ya registró el control como no auditado.
            return
        if usuario.ultimo_acceso is None:
            self.hallazgos.append(Hallazgo(
                severidad=Severidad.ALTA,
                categoria="INACTIVIDAD",
                usuario_id=usuario.id,
                descripcion=f"{usuario.email} nunca ha iniciado sesión",
                recomendacion="Deshabilitar cuenta o requerir activación con verificación.",
                mitre_id="T1078.004",
            ))
            return
        ultimo = asegurar_utc(usuario.ultimo_acceso)
        dias = (ahora_utc() - ultimo).days
        if dias > self.DIAS_INACTIVIDAD_UMBRAL:
            self.hallazgos.append(Hallazgo(
                severidad=Severidad.MEDIA,
                categoria="INACTIVIDAD",
                usuario_id=usuario.id,
                descripcion=f"{usuario.email} inactivo por {dias} días",
                recomendacion="Revisar si la cuenta sigue siendo necesaria. Deshabilitar si no.",
                mitre_id="T1078",
            ))

    def _verificar_privilegios_excesivos(self, usuario: Usuario) -> None:
        peligrosos = self._roles_privilegiados(usuario)
        if usuario.privilegiado and not peligrosos:
            peligrosos = ["admin"]
        if peligrosos:
            self.hallazgos.append(Hallazgo(
                severidad=Severidad.ALTA,
                categoria="PRIVILEGIO_EXCESIVO",
                usuario_id=usuario.id,
                descripcion=f"{usuario.email} posee rol(es) de alto privilegio: {peligrosos}",
                recomendacion="Aplicar principio de mínimo privilegio. Revisar si el rol es justificado.",
                mitre_id="T1078.003",
            ))

    def _verificar_permisos_directos(self, usuario: Usuario) -> None:
        if usuario.permisos_directos:
            self.hallazgos.append(Hallazgo(
                severidad=Severidad.MEDIA,
                categoria="PERMISOS_DIRECTOS",
                usuario_id=usuario.id,
                descripcion=(
                    f"{usuario.email} tiene {len(usuario.permisos_directos)} "
                    "permiso(s) asignados directamente"
                ),
                recomendacion="Migrar permisos a grupos o roles. Eliminar asignaciones directas.",
            ))

    def _verificar_roles_multiples(self, usuario: Usuario) -> None:
        if len(usuario.roles) >= 4:
            self.hallazgos.append(Hallazgo(
                severidad=Severidad.BAJA,
                categoria="ACUMULACION_ROLES",
                usuario_id=usuario.id,
                descripcion=f"{usuario.email} acumula {len(usuario.roles)} roles",
                recomendacion="Revisar si todos los roles son necesarios. Posible privilege creep.",
                mitre_id="T1098",
            ))

    def _verificar_access_keys(self, usuario: Usuario) -> None:
        hoy = ahora_utc()
        for key in usuario.access_keys:
            if not key.activa:
                continue
            creada = asegurar_utc(key.creada)
            dias_creada = (hoy - creada).days
            sufijo = key.key_id[-4:] if key.key_id else "????"
            if dias_creada > self.DIAS_ROTACION_KEY:
                self.hallazgos.append(Hallazgo(
                    severidad=Severidad.ALTA,
                    categoria="ACCESS_KEY_ANTIGUA",
                    usuario_id=usuario.id,
                    descripcion=(
                        f"{usuario.email}: key ...{sufijo} sin rotar hace {dias_creada} días"
                    ),
                    recomendacion=(
                        f"Rotar la access key. Implementar rotación automática cada "
                        f"{self.DIAS_ROTACION_KEY} días."
                    ),
                    mitre_id="T1552.001",
                ))
            if not key.ultimo_uso_auditable:
                continue
            if key.ultimo_uso is not None:
                ultimo_uso = asegurar_utc(key.ultimo_uso)
                dias_uso = (hoy - ultimo_uso).days
                if dias_uso > self.DIAS_KEY_SIN_USO:
                    self.hallazgos.append(Hallazgo(
                        severidad=Severidad.MEDIA,
                        categoria="ACCESS_KEY_INACTIVA",
                        usuario_id=usuario.id,
                        descripcion=(
                            f"{usuario.email}: key ...{sufijo} activa pero sin uso "
                            f"hace {dias_uso} días"
                        ),
                        recomendacion="Revocar la key si no está en uso activo.",
                        mitre_id="T1078",
                    ))
            elif dias_creada > self.DIAS_KEY_SIN_USO:
                self.hallazgos.append(Hallazgo(
                    severidad=Severidad.MEDIA,
                    categoria="ACCESS_KEY_INACTIVA",
                    usuario_id=usuario.id,
                    descripcion=(
                        f"{usuario.email}: key ...{sufijo} nunca usada, "
                        f"creada hace {dias_creada} días"
                    ),
                    recomendacion="Revocar la key si no corresponde a una integración pendiente.",
                    mitre_id="T1078",
                ))

    def _verificar_rotacion_password(self, usuario: Usuario) -> None:
        if usuario.password_ultima_rotacion is None:
            return
        rotacion = asegurar_utc(usuario.password_ultima_rotacion)
        dias = (ahora_utc() - rotacion).days
        if dias > self.DIAS_ROTACION_PASSWORD:
            self.hallazgos.append(Hallazgo(
                severidad=Severidad.MEDIA,
                categoria="PASSWORD_ANTIGUA",
                usuario_id=usuario.id,
                descripcion=f"{usuario.email}: contraseña sin cambiar hace {dias} días",
                recomendacion=(
                    f"Forzar cambio de contraseña. Rotación máxima recomendada: "
                    f"{self.DIAS_ROTACION_PASSWORD} días."
                ),
                mitre_id="T1110",
            ))

    def _verificar_password_cambio_obligatorio(self, usuario: Usuario) -> None:
        if not usuario.password_cambio_obligatorio:
            return
        self.hallazgos.append(Hallazgo(
            severidad=Severidad.ALTA,
            categoria="PASSWORD_CAMBIO_OBLIGATORIO",
            usuario_id=usuario.id,
            descripcion=(
                f"{usuario.email}: la contraseña debe cambiarse en el próximo inicio "
                "(pwdLastSet = 0) o está vencida"
            ),
            recomendacion=(
                "Forzar el cambio de contraseña y revisar si la cuenta sigue en uso. "
                "Una contraseña nunca establecida es un riesgo de toma de cuenta."
            ),
            mitre_id="T1078",
        ))

    def _verificar_cuenta_servicio_interactiva(self, usuario: Usuario) -> None:
        parece_servicio = any(
            usuario.nombre.lower().startswith(p) for p in self.PREFIJOS_CUENTA_SERVICIO
        )
        if (usuario.es_cuenta_servicio or parece_servicio) and usuario.tiene_consola:
            self.hallazgos.append(Hallazgo(
                severidad=Severidad.ALTA,
                categoria="CUENTA_SERVICIO_CONSOLA",
                usuario_id=usuario.id,
                descripcion=(
                    f"{usuario.email}: cuenta de servicio con acceso interactivo "
                    "a consola habilitado"
                ),
                recomendacion=(
                    "Deshabilitar el acceso a consola. Las cuentas de servicio "
                    "solo deben operar via API/keys."
                ),
                mitre_id="T1078.004",
            ))

    def resumen(self) -> dict:
        conteo = {s: 0 for s in Severidad}
        for h in self.hallazgos:
            conteo[h.severidad] += 1
        manuales = sum(1 for h in self.hallazgos if h.origen == "manual")
        return {
            "total_usuarios":        len(self.usuarios),
            "usuarios_activos":      sum(1 for u in self.usuarios if u.activo),
            "total_hallazgos":       len(self.hallazgos),
            "hallazgos_manuales":    manuales,
            "por_severidad":         {s.value: n for s, n in conteo.items()},
            "controles_no_auditados": len(self.controles_fallidos),
            "timestamp":             ahora_utc().isoformat(),
        }
