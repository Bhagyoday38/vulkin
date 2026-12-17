import asyncio
import hashlib
import hmac
import json
import logging
import smtplib
from abc import ABC, abstractmethod
from email.message import EmailMessage
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.models import NotificationDelivery

logger = logging.getLogger(__name__)


class NotificationDispatcher(ABC):
    channel: str

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    @abstractmethod
    async def send(self, subject: str, message: str, payload: dict[str, Any]) -> None:
        raise NotImplementedError


class EmailDispatcher(NotificationDispatcher):
    channel = "email"

    async def send(self, subject: str, message: str, payload: dict[str, Any]) -> None:
        if not (self.settings.smtp_host and self.settings.smtp_sender):
            raise RuntimeError("Email requires SMTP_HOST and SMTP_SENDER")
        recipient = payload.get("recipient") or self.settings.alert_email_recipient
        if not recipient:
            raise ValueError("Email notifications require payload.recipient")
        email = EmailMessage()
        email["Subject"] = subject
        email["From"] = self.settings.smtp_sender
        email["To"] = recipient
        email.set_content(message)
        await asyncio.to_thread(self._send_sync, email)

    def _send_sync(self, email: EmailMessage) -> None:
        with smtplib.SMTP(self.settings.smtp_host, self.settings.smtp_port, timeout=15) as client:
            client.starttls()
            if self.settings.smtp_username:
                client.login(self.settings.smtp_username, self.settings.smtp_password or "")
            client.send_message(email)


class WebhookDispatcher(NotificationDispatcher):
    async def post(
        self,
        url: str | None,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> None:
        if not url:
            raise RuntimeError(f"{self.channel} webhook is not configured")
        async with httpx.AsyncClient(
            verify=self.settings.verify_ssl,
            trust_env=True,
            timeout=self.settings.http_timeout_seconds,
        ) as client:
            response = await client.post(url, json=payload, headers=headers)
            response.raise_for_status()


class SlackDispatcher(WebhookDispatcher):
    channel = "slack"

    async def send(self, subject: str, message: str, payload: dict[str, Any]) -> None:
        await self.post(
            self.settings.slack_webhook_url,
            {"text": f"*{subject}*\n{message}"},
        )


class TeamsDispatcher(WebhookDispatcher):
    channel = "teams"

    async def send(self, subject: str, message: str, payload: dict[str, Any]) -> None:
        await self.post(
            self.settings.teams_webhook_url,
            {"text": f"{subject}\n{message}"},
        )


class MattermostDispatcher(WebhookDispatcher):
    channel = "mattermost"

    async def send(self, subject: str, message: str, payload: dict[str, Any]) -> None:
        await self.post(
            self.settings.mattermost_webhook_url,
            {"text": f"**{subject}**\n{message}"},
        )


class HmacWebhookDispatcher(WebhookDispatcher):
    channel = "webhook"

    async def send(self, subject: str, message: str, payload: dict[str, Any]) -> None:
        secret = self.settings.generic_webhook_secret
        if not secret:
            raise RuntimeError("Generic webhook requires GENERIC_WEBHOOK_SECRET")
        body = {"subject": subject, "message": message, "data": payload}
        encoded = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
        signature = hmac.new(secret.encode("utf-8"), encoded, hashlib.sha256).hexdigest()
        await self.post(
            self.settings.generic_webhook_url,
            body,
            headers={"X-CVE-Intel-Signature": f"sha256={signature}"},
        )


def _dispatchers(settings: Settings) -> dict[str, NotificationDispatcher]:
    return {
        dispatcher.channel: dispatcher
        for dispatcher in (
            EmailDispatcher(settings),
            SlackDispatcher(settings),
            TeamsDispatcher(settings),
            MattermostDispatcher(settings),
            HmacWebhookDispatcher(settings),
        )
    }


async def dispatch_notification(
    session: AsyncSession,
    channel: str,
    subject: str,
    message: str,
    payload: dict[str, Any] | None = None,
    settings: Settings | None = None,
    alert_key: str | None = None,
) -> dict[str, Any]:
    dispatcher = _dispatchers(settings or get_settings()).get(channel)
    if dispatcher is None:
        raise ValueError(f"Unknown notification channel: {channel}")
    existing = None
    if alert_key:
        existing = await session.scalar(
            select(NotificationDelivery).where(
                NotificationDelivery.channel == channel,
                NotificationDelivery.alert_key == alert_key,
            )
        )
        if existing and existing.status != "failed":
            return {"id": existing.id, "channel": channel, "status": "duplicate"}
    if existing:
        delivery = existing
        delivery.subject = subject
        delivery.status = "sending"
        delivery.error = None
    else:
        delivery = NotificationDelivery(
            channel=channel,
            subject=subject,
            alert_key=alert_key,
            status="sending",
        )
        session.add(delivery)
    await session.flush()
    try:
        await dispatcher.send(subject, message, payload or {})
    except (httpx.HTTPError, OSError, RuntimeError, ValueError, smtplib.SMTPException) as exc:
        delivery.status = "failed"
        delivery.error = f"{type(exc).__name__}: {exc}"
        await session.commit()
        logger.error("%s notification delivery failed: %s", channel, exc)
        raise
    delivery.status = "sent"
    await session.commit()
    return {"id": delivery.id, "channel": channel, "status": delivery.status}
