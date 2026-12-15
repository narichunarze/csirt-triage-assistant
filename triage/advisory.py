"""Bilingual (ES/EN) advisory drafts built from templates.

Deliberately template-based: the text sent to a victim organisation is built only
from validated fields (classification, IOCs, CVSS), so the model cannot add
hallucinated facts. Every draft is marked as pending analyst approval and carries
a Traffic Light Protocol (TLP 2.0) label.
"""

from __future__ import annotations

from datetime import date

from .classifier import Classification
from .cvss_scorer import CVSSResult
from .ioc_extractor import IOCs

ACTIONS = {
    "fraud": {
        "es": ["Bloquear los dominios y URLs indicados en el proxy y el filtro de correo.",
               "Restablecer las contraseñas de los usuarios que ingresaron credenciales y activar MFA.",
               "Avisar al personal sobre la campaña y cómo reportar correos sospechosos."],
        "en": ["Block the listed domains and URLs on the proxy and email filter.",
               "Reset passwords of users who entered credentials and enforce MFA.",
               "Warn staff about the campaign and how to report suspicious emails."],
    },
    "malicious-code": {
        "es": ["Aislar de la red los equipos afectados sin apagarlos (preservar evidencia).",
               "Bloquear las IPs, dominios y hashes indicados en el firewall y el EDR.",
               "Verificar que existan respaldos fuera de línea antes de restaurar."],
        "en": ["Isolate affected hosts from the network without powering them off (preserve evidence).",
               "Block the listed IPs, domains and hashes on the firewall and EDR.",
               "Verify offline backups exist before restoring."],
    },
    "intrusion-attempts": {
        "es": ["Bloquear temporalmente las IPs de origen.",
               "Deshabilitar el acceso remoto con contraseña o restringirlo por VPN, y activar MFA.",
               "Revisar los registros en busca de accesos exitosos."],
        "en": ["Temporarily block the source IPs.",
               "Disable password-based remote access or restrict it behind a VPN, and enforce MFA.",
               "Review logs for successful logins."],
    },
    "information-gathering": {
        "es": ["Verificar que solo los servicios necesarios estén expuestos a internet.",
               "Vigilar actividad posterior desde las IPs de origen."],
        "en": ["Ensure only required services are exposed to the internet.",
               "Monitor for follow-up activity from the source IPs."],
    },
    "availability": {
        "es": ["Coordinar con el proveedor de internet la mitigación del tráfico.",
               "Activar el plan de continuidad y comunicar el estado del servicio a los usuarios."],
        "en": ["Coordinate traffic mitigation with the ISP.",
               "Activate the continuity plan and communicate service status to users."],
    },
    "intrusions": {
        "es": ["Desconectar o restringir el sistema comprometido y preservar evidencia.",
               "Cambiar todas las credenciales administrativas del sistema.",
               "Actualizar el software y revisar si hay accesos persistentes (cuentas nuevas, web shells)."],
        "en": ["Disconnect or restrict the compromised system and preserve evidence.",
               "Rotate all administrative credentials of the system.",
               "Patch the software and look for persistence (new accounts, web shells)."],
    },
    "information-content-security": {
        "es": ["Confirmar el origen y el alcance de los datos expuestos.",
               "Solicitar la eliminación de la publicación a la plataforma que la aloja.",
               "Evaluar las obligaciones de notificación a las personas afectadas y a la autoridad."],
        "en": ["Confirm the source and scope of the exposed data.",
               "Request takedown from the hosting platform.",
               "Assess notification duties to affected people and authorities."],
    },
    "vulnerable": {
        "es": ["Aplicar el parche o la mitigación del fabricante lo antes posible.",
               "Revisar los registros en busca de señales de explotación."],
        "en": ["Apply the vendor patch or mitigation as soon as possible.",
               "Review logs for signs of exploitation."],
    },
}
DEFAULT_ACTIONS = {
    "es": ["Contactar al CSIRT con más detalles para completar el análisis."],
    "en": ["Contact the CSIRT with more details to complete the analysis."],
}

PRIORITY_LABEL = {
    "es": {"critical": "Crítica", "high": "Alta", "medium": "Media", "low": "Baja"},
    "en": {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"},
}

TEXT = {
    "es": {
        "draft": "BORRADOR – pendiente de aprobación del analista",
        "title": "Alerta de incidente",
        "date": "Fecha", "ref": "Referencia", "type": "Tipo (RSIT ENISA)", "priority": "Prioridad",
        "summary": "Resumen", "iocs": "Indicadores de compromiso", "actions": "Acciones recomendadas",
        "cvss": "Puntaje CVSS v4.0", "none": "Sin indicadores extraídos.",
        "footer": "Si tiene información adicional, responda a este mensaje citando la referencia.",
    },
    "en": {
        "draft": "DRAFT – pending analyst approval",
        "title": "Incident advisory",
        "date": "Date", "ref": "Reference", "type": "Type (ENISA RSIT)", "priority": "Priority",
        "summary": "Summary", "iocs": "Indicators of compromise", "actions": "Recommended actions",
        "cvss": "CVSS v4.0 score", "none": "No indicators extracted.",
        "footer": "If you have additional information, reply to this message quoting the reference.",
    },
}

IOC_LABELS = {"ipv4": "IPv4", "urls": "URL", "domains": "Domain", "emails": "Email",
              "md5": "MD5", "sha1": "SHA1", "sha256": "SHA256", "cves": "CVE"}


DEFANG_FIELDS = {"ipv4", "urls", "domains", "emails"}


def defang(value: str) -> str:
    """Make network indicators non-clickable, as CSIRTs do in advisories."""
    return value.replace("http", "hxxp", 1).replace(".", "[.]")


def build_advisory(
    lang: str,
    ref: str,
    classification: Classification,
    iocs: IOCs,
    summary: str,
    cvss: CVSSResult | None = None,
    tlp: str = "TLP:AMBER",
) -> str:
    t = TEXT[lang]
    lines = [
        f"**{tlp}** · _{t['draft']}_",
        "",
        f"### {t['title']}",
        f"- **{t['date']}:** {date.today().isoformat()}",
        f"- **{t['ref']}:** {ref}",
        f"- **{t['type']}:** {classification.rsit_class} / {classification.rsit_type}",
        f"- **{t['priority']}:** {PRIORITY_LABEL[lang][classification.priority]}",
    ]
    if cvss and cvss.score is not None:
        lines.append(f"- **{t['cvss']}:** {cvss.score} ({cvss.severity}) – `{cvss.vector}`")

    lines += ["", f"**{t['summary']}**", "", summary.strip(), "", f"**{t['iocs']}**", ""]
    ioc_lines = [
        f"- {IOC_LABELS[field]}: `{defang(v) if field in DEFANG_FIELDS else v}`"
        for field in IOC_LABELS
        for v in getattr(iocs, field)
    ]
    lines += ioc_lines or [t["none"]]

    lines += ["", f"**{t['actions']}**", ""]
    lines += [f"{i}. {a}" for i, a in enumerate(ACTIONS.get(classification.rsit_class, DEFAULT_ACTIONS)[lang], 1)]
    lines += ["", f"_{t['footer']}_"]
    return "\n".join(lines)
