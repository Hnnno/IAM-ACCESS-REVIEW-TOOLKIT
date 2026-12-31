# IAM Access Review Toolkit

Herramienta de auditoría de identidades para entornos AWS, Azure AD / Entra ID y LDAP / Active Directory, orientada a la detección de riesgos y al cumplimiento del principio de mínimo privilegio.

## Descripción

El toolkit automatiza la revisión de configuraciones de acceso, evalúa la postura de seguridad de las identidades frente a vectores de ataque comunes y clasifica los hallazgos por severidad, vinculándolos a técnicas de MITRE ATT&CK.

## Funcionalidades

- Extracción de usuarios, roles y permisos desde AWS IAM (boto3), Microsoft Graph (Azure AD / Entra ID) y LDAP / Active Directory (ldap3).
- Identificación de cuentas con MFA inactivo, inactividad prolongada y privilegios excesivos.
- Detección de políticas AWS peligrosas (`AdministratorAccess`, `PowerUserAccess`, `IAMFullAccess`), políticas inline y customer-managed con `Action: "*"` o `iam:*`.
- Detección de roles privilegiados de Azure y grupos privilegiados de AD, incluyendo membresía anidada.
- Registro explícito de controles no auditados cuando falta un permiso, una licencia o un dato del proveedor (por ejemplo MFA indeterminado o `signInActivity` ausente).
- Entradas manuales opcionales en `src/entradas.py` (usuarios, hallazgos y notas del analista). Si un usuario manual duplica un id ya cargado, o un hallazgo o una nota apuntan a un usuario inexistente, se registra una advertencia y la auditoría continúa.
- Reportes en HTML, JSON y CSV, y alertas a Slack y Microsoft Teams.

Los controles que no pudieron ejecutarse se registran en el reporte en lugar de silenciarse o convertirse en falsos positivos.

## Requisitos

- Python 3.9 o superior.
- Dependencias: `boto3`, `msal`, `requests`, `ldap3`.

```bash
pip install -r requirements.txt
```

Para desarrollo y tests:

```bash
pip install -r requirements-dev.txt
ruff check .
pytest
```

## Configuración y seguridad

Las credenciales se leen desde variables de entorno o desde el perfil AWS local. Usá roles o cuentas de solo lectura.

### AWS

Credenciales del perfil `~/.aws/credentials` o `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`.

### Azure AD / Entra ID

```bash
export AZURE_TENANT_ID=...
export AZURE_CLIENT_ID=...
export AZURE_CLIENT_SECRET=...
```

Permisos de aplicación recomendados: `User.Read.All`, `Directory.Read.All`, `UserAuthenticationMethod.Read.All` y `AuditLog.Read.All` (este último, junto con licencia P1, habilita `signInActivity`).

### LDAP / Active Directory

```bash
export LDAP_HOST=dc01.corp.local
export LDAP_USER='CORP\auditor'
export LDAP_PASSWORD=...
export LDAP_BASE_DN='DC=corp,DC=local'
```

Por defecto se usa LDAPS (puerto 636) con validación de certificado. Opciones: `LDAP_PORT`, `LDAP_USE_SSL`, `LDAP_START_TLS`, `LDAP_TLS_VALIDATE`.

## Uso

Datos de demostración:

```bash
python main.py --fuente demo
```

AWS IAM:

```bash
python main.py --fuente aws
python main.py --fuente aws --perfil nombre-perfil
```

Azure AD:

```bash
python main.py --fuente azure
```

LDAP / Active Directory:

```bash
python main.py --fuente ldap
```

Exportar resultados:

```bash
python main.py --fuente demo --exportar json --salida reports/reporte_iam.json
python main.py --fuente demo --exportar csv --salida reports/reporte_iam.csv
python main.py --fuente demo --exportar todos --salida reports/reporte_iam.html
```

Alertas:

```bash
export SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
export TEAMS_WEBHOOK_URL=https://prod-00.westus.logic.azure.com/...
python main.py --fuente demo --slack
python main.py --fuente demo --teams
python main.py --fuente demo --slack --slack-url https://hooks.slack.com/services/...
python main.py --fuente demo --teams --teams-url https://outlook.office.com/webhook/...
```

Fallar el proceso si hay hallazgos críticos (útil en CI):

```bash
python main.py --fuente demo --fail-on-critical
```

## Estructura del proyecto

- `main.py`: punto de entrada y CLI.
- `src/iam_analyzer.py`: lógica central de análisis y definiciones de riesgo.
- `src/aws_connector.py`: conector AWS IAM.
- `src/azure_connector.py`: conector Microsoft Entra ID.
- `src/ldap_connector.py`: conector LDAP / Active Directory.
- `src/reporter.py`: generación de reportes HTML, JSON y CSV.
- `src/alertas.py`: envío de alertas a Slack y Teams.
- `src/entradas.py`: usuarios, hallazgos y notas manuales.
- `src/report.css` / `src/report.js`: estilos y comportamiento del reporte HTML.
- `front.html`: plantilla del reporte.
- `tests/`: suite de pytest.

## Clasificación de hallazgos

- **CRÍTICA**: riesgos inmediatos (ej. administrador sin MFA).
- **ALTA**: configuraciones inseguras con alto impacto.
- **MEDIA**: desviaciones de mejores prácticas.
- **BAJA**: observaciones de higiene de identidad.

Los controles que no pudieron auditarse aparecen en una sección aparte del reporte.

## Alertas

Las alertas notifican hallazgos de severidad CRÍTICA y ALTA. Los webhooks deben usar HTTPS y hosts permitidos de Slack, Teams o Microsoft Logic Apps / Power Automate.

## Reportes

Los reportes se escriben en `reports/` salvo que se indique otra ruta con `--salida`.
