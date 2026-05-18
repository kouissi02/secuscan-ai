from __future__ import annotations

from email.message import EmailMessage
import smtplib

from app.core.config import settings


def send_email(to_email: str, subject: str, body: str) -> None:
    if not settings.smtp_host:
        return

    message = EmailMessage()
    message["From"] = settings.smtp_from_email
    message["To"] = to_email
    message["Subject"] = subject
    message.set_content(body)

    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as smtp:
        smtp.starttls()
        if settings.smtp_username and settings.smtp_password:
            smtp.login(settings.smtp_username, settings.smtp_password)
        smtp.send_message(message)


def scan_completed_body(scan_name: str, target: str, score: int | None, risk_level: str | None) -> str:
    return (
        f"SecuScan AI completed a passive scan.\n\n"
        f"Scan: {scan_name}\n"
        f"Target: {target}\n"
        f"Score: {score if score is not None else 'N/A'} / 100\n"
        f"Risk level: {risk_level or 'N/A'}\n\n"
        "Open the dashboard to review findings and export the full PDF report."
    )
