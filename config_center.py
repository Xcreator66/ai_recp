"""Centralized configuration registry, fail-closed DB config cache, honest readiness engine, preferences, WhatsApp & Assistant."""
from datetime import datetime, timedelta, timezone
import asyncio
import hashlib
import json
import logging
import os
import re
import time
from typing import Annotated, Any, Literal
from urllib.parse import urlparse
from uuid import UUID, uuid5, NAMESPACE_URL

import httpx
from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field, StrictBool

if __package__:
    from . import admin, gmail
    from .rc7 import whatsapp as wa_proto
    from .rc7 import whatsapp_service
else:
    import admin, gmail
    from rc7 import whatsapp as wa_proto
    from rc7 import whatsapp_service

router = APIRouter()
Auth = Annotated[str | None, Header()]


def _entry(
    key: str,
    category: str,
    provider: str,
    *,
    secret: bool,
    required: bool,
    fmt: str,
    where: str,
    feature: str,
    validation: str,
    restart: bool,
    external_approval: str,
    action: str,
) -> dict[str, Any]:
    return {
        "key": key,
        "category": category,
        "provider": provider,
        "secret": secret,
        "required": required,
        "format": fmt,
        "where": where,
        "feature": feature,
        "validation": validation,
        "restart": restart,
        "external_approval": external_approval,
        "action": action,
    }


# Canonical environment registry audited against every os.getenv across backend modules.
ENV_REGISTRY = [
    _entry("SUPABASE_URL", "bootstrap", "Supabase", secret=False, required=True, fmt="https://<ref>.supabase.co", where="Render env", feature="All platform persistence", validation="HTTPS URL check + DB RPC ping", restart=True, external_approval="None (project provisioned)", action="Set Supabase project HTTPS URL"),
    _entry("SUPABASE_PUBLISHABLE_KEY", "bootstrap", "Supabase", secret=False, required=True, fmt="sb_publishable_... / JWT anon", where="Render env", feature="Auth & mobile config", validation="Non-empty project publishable key", restart=True, external_approval="None", action="Set Supabase publishable/anon key"),
    _entry("SUPABASE_SERVICE_ROLE_KEY", "bootstrap", "Supabase", secret=True, required=True, fmt="sb_secret_... / JWT service_role", where="Render env", feature="Server RPC authorization", validation="Authenticated DB RPC execution", restart=True, external_approval="None", action="Set Supabase service_role secret key"),
    _entry("WEBHOOK_MASTER_SECRET", "bootstrap", "Platform", secret=True, required=True, fmt=">=43 chars URL-safe base64", where="Render env", feature="Website webhook HMAC signatures", validation="Minimum byte length check", restart=True, external_approval="None", action="Generate >=43 char random secret"),
    _entry("VOICE_RESULT_SPOOL_DIR", "bootstrap", "POSIX Worker", secret=False, required=False, fmt="POSIX directory path chmod 0700", where="Render persistent disk", feature="Crash-safe voice result journaling", validation="POSIX stat mode 0700 check", restart=True, external_approval="None", action="Mount chmod 0700 persistent POSIX disk"),
    _entry("SAGI_MONITOR_TOKEN", "secret", "Operations", secret=True, required=False, fmt="Random >=32 chars", where="Render env", feature="/ops/health bearer authentication", validation="Constant-time bearer compare", restart=False, external_approval="None", action="Set operator monitoring token"),
    _entry("MAINTENANCE_MODE", "runtime", "Platform", secret=False, required=False, fmt="'true' | 'false'", where="Config Center DB (fallback env)", feature="Global dispatch freeze fallback", validation="Strict boolean parse", restart=False, external_approval="None", action="Toggle via Config Center maintenance_mode"),
    _entry("AI_CHAT_COMPLETIONS_URL", "runtime", "OpenAI/Compatible", secret=False, required=False, fmt="https://<host>/v1/chat/completions", where="Render env", feature="AI drafting & assistant NLP", validation="HTTPS host check without credentials", restart=False, external_approval="None", action="Set HTTPS chat completions URL"),
    _entry("AI_API_KEY", "secret", "OpenAI/Compatible", secret=True, required=False, fmt="sk-... API key (alias OPENAI_API_KEY)", where="Render env", feature="AI drafting & assistant NLP", validation="Provider API response check", restart=False, external_approval="API billing account active", action="Set funded OpenAI / AI API key"),
    _entry("AI_MODEL", "runtime", "OpenAI/Compatible", secret=False, required=False, fmt="Model ID (e.g. gpt-4.1-mini)", where="Config Center DB (fallback env)", feature="AI model selection", validation="Regex [A-Za-z0-9._:/-]{2,80}", restart=False, external_approval="None", action="Manage via Config Center ai_model"),
    _entry("ENABLE_LIVE_EMAIL", "runtime", "Email", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="All live outbound email sends", validation="Flag check in email_engine.send", restart=False, external_approval="None", action="Set 'true' only when mailbox approved"),
    _entry("ENABLE_AUTO_EMAIL", "runtime", "Email", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Autonomous email replies", validation="Flag check in automation.live_auto()", restart=False, external_approval="None", action="Set 'true' after pilot verification"),
    _entry("ENABLE_EMAIL_MONITOR", "runtime", "Email", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Mailbox recovery monitor loop", validation="Flag check in email_recovery.cycle()", restart=False, external_approval="None", action="Enable mailbox recovery loop"),
    _entry("GOOGLE_CLIENT_ID", "secret", "Google OAuth", secret=False, required=False, fmt="<id>.apps.googleusercontent.com", where="Render env", feature="Gmail OAuth inbox/send", validation="OAuth URL + client check", restart=False, external_approval="Google Cloud consent", action="Set Google OAuth Client ID"),
    _entry("GOOGLE_CLIENT_SECRET", "secret", "Google OAuth", secret=True, required=False, fmt="GOCSPX-...", where="Render env", feature="Gmail OAuth token exchange", validation="OAuth exchange probe", restart=False, external_approval="Google CASA AL1 verification", action="Set OAuth secret + pass CASA AL1"),
    _entry("GOOGLE_REDIRECT_URI", "runtime", "Google OAuth", secret=False, required=False, fmt="https://<api>/oauth/gmail/callback", where="Render env", feature="Gmail OAuth callback", validation="Exact HTTPS path /oauth/gmail/callback", restart=False, external_approval="Authorized in Google Console", action="Set Gmail OAuth callback URL"),
    _entry("GMAIL_ENCRYPTION_KEY", "secret", "Google OAuth", secret=True, required=False, fmt="32-byte URL-safe base64", where="Render env", feature="Encrypt stored refresh tokens", validation="32-byte decoded key length check", restart=True, external_approval="None", action="Generate 32-byte Fernet/AES key"),
    _entry("ENABLE_MICROSOFT_EMAIL", "runtime", "Microsoft Graph", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Microsoft/Outlook OAuth", validation="Flag check in universal_email", restart=False, external_approval="Microsoft Entra verification", action="Enable Microsoft Graph email"),
    _entry("ENABLE_MICROSOFT_AUTO_EMAIL", "runtime", "Microsoft Graph", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Autonomous Microsoft replies", validation="Flag check in automation/email", restart=False, external_approval="Microsoft Graph production approval", action="Enable automated Outlook email"),
    _entry("MICROSOFT_CLIENT_ID", "secret", "Microsoft Graph", secret=False, required=False, fmt="UUID", where="Render env", feature="Microsoft Graph OAuth", validation="Non-empty UUID", restart=False, external_approval="Entra publisher verification", action="Set Entra Application Client ID"),
    _entry("MICROSOFT_CLIENT_SECRET", "secret", "Microsoft Graph", secret=True, required=False, fmt="Client secret string", where="Render env", feature="Microsoft Graph token exchange", validation="OAuth exchange probe", restart=False, external_approval="Entra publisher verification", action="Set Entra Client Secret"),
    _entry("MICROSOFT_REDIRECT_URI", "runtime", "Microsoft Graph", secret=False, required=False, fmt="https://<api>/oauth/microsoft/callback", where="Render env", feature="Microsoft OAuth callback", validation="Exact HTTPS path /oauth/microsoft/callback", restart=False, external_approval="Registered in Entra", action="Set Microsoft OAuth callback URL"),
    _entry("ENABLE_STANDARD_EMAIL", "runtime", "IMAP/SMTP", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="IMAP/SMTP domain email", validation="Flag check in standard_email", restart=False, external_approval="None", action="Enable custom domain IMAP/SMTP"),
    _entry("ENABLE_STANDARD_AUTO_EMAIL", "runtime", "IMAP/SMTP", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Auto-reply on IMAP/SMTP", validation="Flag check in standard_email", restart=False, external_approval="Domain approval per workspace", action="Enable IMAP/SMTP autonomous replies"),
    _entry("STANDARD_EMAIL_PROFILES", "runtime", "IMAP/SMTP", secret=False, required=False, fmt="JSON map of TLS host/ports", where="Render env", feature="Custom IMAP/SMTP providers", validation="JSON schema parse + TLS port check", restart=False, external_approval="None", action="Configure IMAP/SMTP profile map"),
    _entry("STANDARD_EMAIL_STARTTLS_PROFILES", "runtime", "IMAP/SMTP", secret=False, required=False, fmt="JSON string array", where="Render env", feature="STARTTLS port 587 profiles", validation="JSON array parse", restart=False, external_approval="None", action="List STARTTLS-only email profiles"),
    _entry("ENABLE_LIVE_VOICE", "runtime", "Exotel", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Exotel + Sarvam voice subsystem", validation="Checked in telephony.cfg()", restart=False, external_approval="Exotel KYC & virtual number", action="Enable voice adapter configuration"),
    _entry("ENABLE_RC7_PHONE_PLANNING", "runtime", "Exotel", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Call-first phone queue planning", validation="Flag check in rc7_api & telephony", restart=False, external_approval="None", action="Enable RC7 call planning"),
    _entry("ENABLE_RC7_PHONE_DISPATCH", "runtime", "Exotel", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Autonomous phone worker loop", validation="Flag check in telephony.independent_enabled()", restart=False, external_approval="Exotel KYC + DLT", action="Enable independent phone worker"),
    _entry("ENABLE_RC7_EXOTEL_ADAPTER", "runtime", "Exotel", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="ExotelAdapter live outbound dial", validation="Flag check in ExotelAdapter.submit()", restart=False, external_approval="Exotel production approval", action="Enable Exotel outbound dial adapter"),
    _entry("EXOTEL_VOICE_HOST", "runtime", "Exotel", secret=False, required=False, fmt="'api.in.exotel.com' | 'api.exotel.com'", where="Render env", feature="Exotel REST API host", validation="Allowlisted EXOTEL_HOSTS check", restart=False, external_approval="None", action="Select India/Global Exotel API host"),
    _entry("EXOTEL_ACCOUNT_COUNTRY", "runtime", "Exotel", secret=False, required=False, fmt="ISO-2 e.g. 'IN'", where="Render env", feature="Exotel number region rules", validation="Country string check", restart=False, external_approval="Exotel KYC", action="Set EXOTEL_ACCOUNT_COUNTRY=IN"),
    _entry("EXOTEL_ACCOUNT_SID", "secret", "Exotel", secret=True, required=False, fmt="Alphanumeric SID [A-Za-z0-9_-]+", where="Render env", feature="Exotel outbound call API", validation="SAFE_ID regex + Exotel GET probe", restart=False, external_approval="Exotel KYC approval", action="Set Exotel Account SID"),
    _entry("EXOTEL_API_KEY", "secret", "Exotel", secret=True, required=False, fmt="Exotel API Key", where="Render env", feature="Exotel Basic Auth key", validation="Non-empty credential check", restart=False, external_approval="Exotel KYC approval", action="Set Exotel API Key"),
    _entry("EXOTEL_API_TOKEN", "secret", "Exotel", secret=True, required=False, fmt="Exotel API Token", where="Render env", feature="Exotel Basic Auth token", validation="Non-empty credential check", restart=False, external_approval="Exotel KYC approval", action="Set Exotel API Token"),
    _entry("EXOTEL_EVENT_USER", "secret", "Exotel", secret=True, required=False, fmt="Webhook Basic user", where="Render env", feature="Exotel inbound CDR import", validation="Checked in customer_service", restart=False, external_approval="Exotel webhook setup", action="Set Exotel inbound webhook user"),
    _entry("EXOTEL_EVENT_PASSWORD", "secret", "Exotel", secret=True, required=False, fmt="Webhook Basic password", where="Render env", feature="Exotel inbound CDR import", validation="Checked in customer_service", restart=False, external_approval="Exotel webhook setup", action="Set Exotel inbound webhook password"),
    _entry("ENABLE_EXOTEL_INBOUND_IMPORT", "runtime", "Exotel", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Inbound missed-call import", validation="Flag check in customer_service", restart=False, external_approval="Exotel passthru applet", action="Enable inbound Exotel call webhooks"),
    _entry("VOICE_PUBLIC_ORIGIN", "runtime", "Exotel", secret=False, required=False, fmt="https://<backend-host>", where="Render env", feature="Exotel status & media callbacks", validation="HTTPS URL without path/query", restart=False, external_approval="Public TLS domain active", action="Set HTTPS origin for voice callbacks"),
    _entry("VOICE_CONCURRENT_CHANNELS", "runtime", "Exotel", secret=False, required=False, fmt="Integer 1..1000", where="Render env", feature="Voice worker concurrency", validation="Integer bounds 1..1000 in telephony.cfg()", restart=True, external_approval="Exotel channel quota", action="Set licensed concurrent channel cap"),
    _entry("VOICE_SIGNING_KEY", "secret", "Exotel", secret=True, required=False, fmt="32-byte base64url", where="Render env", feature="Sign/verify Exotel webhook URLs", validation="32-byte decoded key length check", restart=True, external_approval="None", action="Generate 32-byte webhook signing key"),
    _entry("VOICE_TRANSCRIPT_KEY", "secret", "Exotel", secret=True, required=False, fmt="32-byte base64url", where="Render env", feature="Encrypt call transcripts", validation="32-byte decoded length & != signing", restart=True, external_approval="None", action="Generate 32-byte transcript cipher key"),
    _entry("SARVAM_API_KEY", "secret", "Sarvam AI", secret=True, required=False, fmt="Sarvam subscription key", where="Render env", feature="Voice STT & TTS synthesis", validation="Non-empty key in telephony.cfg()", restart=False, external_approval="Sarvam AI active plan", action="Add Sarvam AI subscription key"),
    _entry("ENABLE_RC7_PHONE_PROOF", "runtime", "Phone Proof", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="OTP phone proof verification", validation="Flag check in phone_proof & worker", restart=False, external_approval="DLT SMS approved", action="Enable OTP phone verification"),
    _entry("VERIFICATION_SMS_HOST", "runtime", "Exotel DLT SMS", secret=False, required=False, fmt="api.in.exotel.com / api.exotel.com", where="Render env", feature="Verification OTP SMS", validation="Allowlisted host check", restart=False, external_approval="DLT onboarding", action="Set SMS API host"),
    _entry("VERIFICATION_SMS_SENDER", "runtime", "Exotel DLT SMS", secret=False, required=False, fmt="6-char DLT Header ID", where="Render env", feature="Verification OTP SMS", validation="Non-empty header ID", restart=False, external_approval="TRAI DLT Header approval", action="Set DLT SMS sender header"),
    _entry("VERIFICATION_SMS_DLT_ENTITY", "runtime", "Exotel DLT SMS", secret=False, required=False, fmt="Numeric DLT PE ID", where="Render env", feature="TRAI DLT compliance", validation="Non-empty Entity ID", restart=False, external_approval="TRAI DLT Principal Entity approval", action="Set DLT Entity ID"),
    _entry("VERIFICATION_SMS_DLT_TEMPLATE", "runtime", "Exotel DLT SMS", secret=False, required=False, fmt="Numeric DLT Template ID", where="Render env", feature="TRAI DLT OTP SMS", validation="Non-empty Template ID", restart=False, external_approval="TRAI DLT Template approval", action="Set DLT OTP Template ID"),
    _entry("VERIFICATION_SMS_BODY", "runtime", "Exotel DLT SMS", secret=False, required=False, fmt="DLT message format with {code}", where="Render env", feature="Verification SMS text", validation="Must match approved DLT wording", restart=False, external_approval="TRAI DLT Template match", action="Match exact DLT SMS wording"),
    _entry("VERIFICATION_HMAC_SECRET", "secret", "Phone Proof", secret=True, required=False, fmt=">=32 chars secret", where="Render env", feature="Verification challenge HMAC", validation="Non-empty secret check", restart=True, external_approval="None", action="Generate HMAC secret for verifications"),
    _entry("VERIFICATION_EMAIL_API_KEY", "secret", "Resend", secret=True, required=False, fmt="re_... Resend key", where="Render env", feature="Lead verification emails", validation="Non-empty Resend API key", restart=False, external_approval="Verified sending domain", action="Set Resend verification API key"),
    _entry("VERIFICATION_EMAIL_FROM", "runtime", "Resend", secret=False, required=False, fmt="noreply@<verified-domain>", where="Render env", feature="Lead verification email sender", validation="Valid RFC email format", restart=False, external_approval="Resend domain DNS verified", action="Set verified verification sender"),
    _entry("ENABLE_PUBLIC_WEBSITE", "runtime", "Public Intake", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Public website enquiry form", validation="Flag check in public_website", restart=False, external_approval="None", action="Enable public intake gateway"),
    _entry("ENABLE_PUBLIC_BOT_CHECK", "runtime", "Cloudflare", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Turnstile bot verification", validation="Flag check in public_website", restart=False, external_approval="Cloudflare Turnstile site configured", action="Enable Cloudflare Turnstile check"),
    _entry("ENABLE_PUBLIC_EMAIL_VERIFICATION", "runtime", "Public Intake", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Public form email verification", validation="Flag check in public_website", restart=False, external_approval="Verification email sender ready", action="Enable public email verification"),
    _entry("ENABLE_PUBLIC_PHONE_VERIFICATION", "runtime", "Public Intake", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Public form OTP phone verification", validation="Flag check in public_website", restart=False, external_approval="DLT SMS approved", action="Enable public phone verification"),
    _entry("ENABLE_PUBLIC_VERIFIED_RELEASE", "runtime", "Public Intake", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Auto-release verified public leads", validation="Requires all 6 verification flags", restart=False, external_approval="Resend + Turnstile + DLT", action="Enable verified public lead auto-release"),
    _entry("TURNSTILE_SITE_KEY", "runtime", "Cloudflare", secret=False, required=False, fmt="0x4AAAAAAA...", where="Render env", feature="Public form widget", validation="Non-empty site key", restart=False, external_approval="Cloudflare account", action="Set Cloudflare Turnstile site key"),
    _entry("TURNSTILE_SECRET_KEY", "secret", "Cloudflare", secret=True, required=False, fmt="0x4AAAAAAA...", where="Render env", feature="Turnstile siteverify check", validation="Siteverify HTTPS response", restart=False, external_approval="Cloudflare account", action="Set Cloudflare Turnstile secret key"),
    _entry("TURNSTILE_FORM_HOST", "runtime", "Cloudflare", secret=False, required=False, fmt="Hostname allowlist for forms", where="Render env", feature="Turnstile hostname verification", validation="Hostname check", restart=False, external_approval="None", action="Set allowed Turnstile hostname"),
    _entry("MARKETING_ACCOUNTS_JSON", "secret", "Resend/Marketing", secret=True, required=False, fmt="JSON map {<biz_uuid>: {...}}", where="Render env", feature="Per-workspace Resend & WA campaign creds", validation="JSON schema + sender/secret validation", restart=False, external_approval="Resend DNS + WA templates", action="Configure MARKETING_ACCOUNTS_JSON"),
    _entry("MARKETING_PUBLIC_URL", "runtime", "Resend/Marketing", secret=False, required=False, fmt="https://<api-origin>", where="Render env", feature="Unsubscribe & media links", validation="HTTPS URL without path", restart=False, external_approval="Public HTTPS domain", action="Set HTTPS origin for marketing links"),
    _entry("ENABLE_MARKETING_DISPATCH", "runtime", "Resend/Marketing", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Marketing dispatch loop", validation="Flag check in marketing.cycle()", restart=False, external_approval="Resend/Meta approval", action="Enable campaign dispatch loop"),
    _entry("ENABLE_MARKETING_MEDIA_UPLOAD", "runtime", "Resend/Marketing", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Marketing image/media uploads", validation="Flag check in media_upload", restart=False, external_approval="Supabase Storage bucket configured", action="Enable marketing media upload"),
    _entry("ENABLE_RC7_CAMPAIGN_SCHEDULING", "runtime", "Resend/Marketing", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Reviewed RC7 campaign scheduling", validation="Flag check in marketing/rc7_api", restart=False, external_approval="None", action="Enable RC7 reviewed campaign approval"),
    _entry("ENABLE_RC7_CAMPAIGN_DISPATCH", "runtime", "Resend/Marketing", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="RC7 approved campaign sending", validation="Flag check in marketing.cycle()", restart=False, external_approval="Resend / Meta template approval", action="Enable RC7 approved campaign dispatch"),
    _entry("WHATSAPP_GRAPH_VERSION", "runtime", "Meta WhatsApp", secret=False, required=False, fmt="v21.0 (v[0-9]+\\.[0-9]+)", where="Render env", feature="Meta Cloud Graph API calls", validation="Version regex v\\d+\\.\\d+", restart=False, external_approval="None", action="Set Meta Graph version e.g. v21.0"),
    _entry("WHATSAPP_WEBHOOK_VERIFY_TOKEN", "secret", "Meta WhatsApp", secret=True, required=False, fmt="Random verify string", where="Render env", feature="GET /whatsapp/webhook challenge", validation="Constant-time hub.verify_token match", restart=False, external_approval="Registered in Meta App Dashboard", action="Set Meta webhook verify token"),
    _entry("WHATSAPP_APP_SECRET", "secret", "Meta WhatsApp", secret=True, required=False, fmt="Meta App Secret hex", where="Render env", feature="X-Hub-Signature-256 verification", validation="HMAC-SHA256 verification on webhook", restart=False, external_approval="Meta Business Verification", action="Set Meta App Secret"),
    _entry("WHATSAPP_ACCESS_TOKEN", "secret", "Meta WhatsApp", secret=True, required=False, fmt="Platform System User permanent token", where="Render env", feature="Meta Cloud API (admin-provisioned bindings only)", validation="Requires active DB rc7_whatsapp_provisioned_bindings row", restart=False, external_approval="Meta System User permission", action="Use only for admin-provisioned workspace bindings; per-tenant tokens belong in WHATSAPP_TENANT_TOKENS_JSON"),
    _entry("WHATSAPP_TENANT_TOKENS_JSON", "secret", "Meta WhatsApp", secret=True, required=False, fmt='JSON {<biz>: {"phone_number_id":..,"token":..}}', where="Render env", feature="Tenant-isolated Meta WA tokens", validation="Strict business+phone_number_id lookup", restart=False, external_approval="Meta Embedded Signup / System User", action="Provision tenant-bound WA token mapping"),
    _entry("WHATSAPP_DEFAULT_SERVICE_TEMPLATE", "runtime", "Meta WhatsApp", secret=False, required=False, fmt="Approved Meta utility template name", where="Render env", feature="Outbound WhatsApp follow-up outside 24h window", validation="Verified against Meta Graph APPROVED status or admin provision", restart=False, external_approval="Meta template review", action="Set approved utility/service template name if sending outside 24h window"),
    _entry("WHATSAPP_DEFAULT_TEMPLATE_LANG", "runtime", "Meta WhatsApp", secret=False, required=False, fmt="ISO language code (default 'en')", where="Render env", feature="Template language code", validation="Matched against verified Meta template language", restart=False, external_approval="None", action="Set template language code e.g. en"),
    _entry("FCM_PROJECT_ID", "runtime", "Firebase", secret=False, required=False, fmt="Firebase GCP project ID", where="Render env", feature="Android push notifications", validation="Non-empty project ID + service JSON", restart=True, external_approval="Firebase project configured", action="Set Firebase project ID"),
    _entry("GOOGLE_APPLICATION_CREDENTIALS", "secret", "Firebase", secret=True, required=False, fmt="Path to service-account JSON file", where="Render secret file", feature="Firebase Admin SDK auth", validation="File exists & readable JSON on host", restart=True, external_approval="Firebase service account key", action="Mount Firebase service account JSON"),
    _entry("ENABLE_PUSH", "runtime", "Firebase", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Notification worker push sends", validation="Flag check in notifications.push_enabled()", restart=False, external_approval="Firebase + mobile google-services.json", action="Enable FCM push notifications"),
    _entry("ENABLE_USAGE_GUARD", "runtime", "Billing/Safety", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Pre-dispatch budget & limit reserve", validation="Required by calls/marketing/whatsapp/email", restart=False, external_approval="None", action="Must be 'true' in production"),
    _entry("ENABLE_BILLING_DRAFTS", "runtime", "Billing", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Monthly draft invoice generation", validation="Flag check in worker.billing_cycle()", restart=False, external_approval="None", action="Enable draft billing tick"),
    _entry("ENABLE_BILLDESK", "runtime", "BillDesk", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Online subscription & invoice checkout", validation="billing.cfg() full credential validation", restart=False, external_approval="BillDesk merchant onboarding", action="Enable BillDesk checkout after KYC"),
    _entry("BILLDESK_ENVIRONMENT", "runtime", "BillDesk", secret=False, required=False, fmt="'production' | 'uat'", where="Render env", feature="Select BillDesk UAT vs production", validation="'production' or 'uat' in billing.cfg()", restart=False, external_approval="BillDesk UAT/Prod signoff", action="Use 'uat' on staging only"),
    _entry("BILLDESK_UAT_PROJECT_REF", "runtime", "BillDesk", secret=False, required=False, fmt="20-char staging Supabase ref", where="Render env", feature="Bind UAT checkout to non-prod DB", validation="Ref match check != prod project", restart=False, external_approval="None", action="Set isolated staging ref for UAT"),
    _entry("BILLDESK_MERCHANT_ID", "secret", "BillDesk", secret=True, required=False, fmt="Alphanumeric <=10 chars", where="Render env", feature="BillDesk Neo API", validation="Regex [A-Za-z0-9]{1,10}", restart=False, external_approval="BillDesk merchant onboarding", action="Set BillDesk merchant ID"),
    _entry("BILLDESK_CLIENT_ID", "secret", "BillDesk", secret=True, required=False, fmt="Non-empty client ID", where="Render env", feature="BillDesk Neo API", validation="Non-empty check in billing.cfg()", restart=False, external_approval="BillDesk merchant onboarding", action="Set BillDesk client ID"),
    _entry("BILLDESK_SIGN_KEY", "secret", "BillDesk", secret=True, required=False, fmt=">=32 chars signing secret", where="Render env", feature="JWS HMAC request signing", validation="Length >=32 & != enc key", restart=False, external_approval="BillDesk merchant onboarding", action="Set BillDesk signing key"),
    _entry("BILLDESK_ENC_KEY", "secret", "BillDesk", secret=True, required=False, fmt="Exact 32 bytes encryption key", where="Render env", feature="JWE A256GCM encryption", validation="Exact 32 bytes length check", restart=False, external_approval="BillDesk merchant onboarding", action="Set 32-byte BillDesk encryption key"),
    _entry("ENABLE_PLATFORM_ADMIN", "runtime", "Platform Admin", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="MFA-protected operator console", validation="Flag check in admin.enabled()", restart=False, external_approval="Admin MFA enrolled", action="Enable operator admin API & console"),
    _entry("ENABLE_RC7_REVIEW", "runtime", "RC7", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="RC7 workspace review & lifecycle APIs", validation="Flag check in rc7_api.enabled()", restart=False, external_approval="None", action="Set 'true' for RC7 deployments"),
    _entry("ENABLE_RC7_EMAIL_ONLY_INTAKE", "runtime", "RC7", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Email-only lead intake endpoint", validation="Flag check in rc7_api", restart=False, external_approval="None", action="Enable email-only customer intake"),
    _entry("ENABLE_RC7_PHONE_ONLY_INTAKE", "runtime", "RC7", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Phone-only lead intake + consent proof", validation="Flag check in rc7_api", restart=False, external_approval="None", action="Enable phone-only intake"),
    _entry("ENABLE_SCHEDULED_EXECUTION", "runtime", "Scheduler", secret=False, required=False, fmt="'true' | 'false'", where="Render env", feature="Supabase Cron bounded execution endpoint (/internal/cron/tick)", validation="Flag check in cron_worker.scheduled_enabled()", restart=False, external_approval="Supabase pg_cron + pg_net enabled", action="Set 'true' when switching from continuous worker to Supabase Cron"),
    _entry("SAGI_CRON_SECRET", "secret", "Scheduler", secret=True, required=False, fmt=">=43 chars URL-safe base64", where="Render env + Supabase Vault", feature="Authenticate /internal/cron/tick requests", validation="Constant-time HMAC compare against Vault sagi_cron_secret", restart=False, external_approval="None", action="Generate independent >=43 char secret and store in Render + Vault"),
    _entry("RENDER_FREE_TIER", "runtime", "Hosting", secret=False, required=False, fmt="'true' | 'false' (default 'true')", where="Render env", feature="Report Render Free outbound port 25/465/587 block, 750h/mo, and ephemeral disk limits", validation="Boolean tier declaration", restart=False, external_approval="Render paid plan required for SMTP 465/587 & persistent disk", action="Keep 'true' on Render Free; set 'false' only after upgrading Render tier"),
    _entry("MAILBOX_SYNC_INTERVAL_SEC", "runtime", "Scheduler", secret=False, required=False, fmt="Integer 60..900 (default 180)", where="Render env -> DB sync", feature="Quota-aware Gmail/MS Graph sync frequency", validation="Synced to rc7_scheduler_state.mailbox_sync_interval_sec", restart=False, external_approval="None", action="Tune mailbox sync cadence within free-tier quotas"),
    _entry("CRON_TICK_MAX_SECONDS", "runtime", "Scheduler", secret=False, required=False, fmt="Integer 5..25 (default 15)", where="Render env", feature="Hard per-tick wall-clock and operation timeout budget", validation="Clamped [5, 25] in cron_worker", restart=False, external_approval="None", action="Bound per-tick execution well below pg_net timeout"),
    _entry("CRON_HTTP_TIMEOUT_MS", "runtime", "Scheduler", secret=False, required=False, fmt="Integer 10000..120000 (default 65000)", where="Render env -> DB sync", feature="pg_net HTTP timeout covering Render Free cold starts + tick budget", validation="Synced to rc7_scheduler_state.http_timeout_ms", restart=False, external_approval="None", action="Maintain >=65000ms on Render Free to tolerate cold starts"),
]

_CONFIG_CACHE: dict[str, Any] = {}
_CONFIG_LOADED_AT: float = 0.0
_CONFIG_TTL_SEC = 30.0
_CONFIG_DB_REACHABLE: bool = True
_DEFAULTS = {
    "ai_model": "gpt-4.1-mini",
    "call_max_duration_sec": 180,
    "retry_max_attempts": 3,
    "maintenance_mode": False,
    "min_supported_app_version": "1.1.0",
    "recommended_app_version": "1.1.0",
    "platform_fee_paise": 75000,
    "call_minute_paise": 500,
    "email_paise": 50,
    "ai_ktoken_paise": 25,
    "whatsapp_marketing_paise": 100,
    "whatsapp_ai_paise": 50,
    "marketing_email_paise": 15,
}


def invalidate_config_cache() -> None:
    global _CONFIG_LOADED_AT, _CONFIG_DB_REACHABLE
    _CONFIG_LOADED_AT = 0.0
    _CONFIG_DB_REACHABLE = True
    _CONFIG_CACHE.clear()


def set_cached_override(values: dict[str, Any]) -> None:
    """Explicitly populate cache after confirmed DB mutation or test fixture setup."""
    global _CONFIG_LOADED_AT, _CONFIG_DB_REACHABLE
    _CONFIG_CACHE.update(values)
    _CONFIG_LOADED_AT = time.monotonic()
    _CONFIG_DB_REACHABLE = True


async def effective_config(*, strict: bool = False) -> dict[str, Any]:
    """Fetch authoritative runtime config from PostgreSQL with bounded TTL cache.

    Fail-closed behavior: when SUPABASE_URL + SUPABASE_SERVICE_ROLE_KEY are configured
    for live execution and PostgreSQL is unreachable with no fresh override, strict=True
    returns maintenance_mode=True and config_available=False rather than permissive defaults.
    """
    global _CONFIG_LOADED_AT, _CONFIG_DB_REACHABLE
    now = time.monotonic()
    if _CONFIG_CACHE and (now - _CONFIG_LOADED_AT) < _CONFIG_TTL_SEC:
        return {**_DEFAULTS, **_CONFIG_CACHE, "config_available": _CONFIG_DB_REACHABLE}

    env_maint = os.getenv("MAINTENANCE_MODE", "").strip().lower() == "true"
    db_configured = _present("SUPABASE_URL") and _present("SUPABASE_SERVICE_ROLE_KEY")
    if db_configured:
        try:
            data = await gmail.core().rpc("rc7_effective_config", {})
            if isinstance(data, dict):
                _CONFIG_CACHE.clear()
                _CONFIG_CACHE.update(data)
                if env_maint:
                    _CONFIG_CACHE["maintenance_mode"] = True
                _CONFIG_LOADED_AT = now
                _CONFIG_DB_REACHABLE = True
                return {**_DEFAULTS, **_CONFIG_CACHE, "config_available": True}
        except Exception:
            _CONFIG_DB_REACHABLE = False
            if strict:
                return {**_DEFAULTS, "maintenance_mode": True, "config_available": False}
    env_fallback: dict[str, Any] = {}
    if os.getenv("AI_MODEL", "").strip():
        env_fallback["ai_model"] = os.getenv("AI_MODEL", "").strip()
    if env_maint:
        env_fallback["maintenance_mode"] = True
    return {**_DEFAULTS, **env_fallback, **_CONFIG_CACHE, "config_available": True}


def cached_value(key: str, default: Any = None) -> Any:
    if key in _CONFIG_CACHE:
        return _CONFIG_CACHE[key]
    if key == "ai_model" and os.getenv("AI_MODEL", "").strip():
        return os.getenv("AI_MODEL", "").strip()
    return _DEFAULTS.get(key, default)


def _present(name: str) -> bool:
    return bool(os.getenv(name, "").strip())


def _flag(name: str) -> bool:
    return os.getenv(name, "").strip().lower() == "true"


def _valid_ai_config() -> bool:
    url = os.getenv("AI_CHAT_COMPLETIONS_URL", "").strip()
    key = os.getenv("AI_API_KEY", "").strip() or os.getenv("OPENAI_API_KEY", "").strip()
    model = str(cached_value("ai_model", "") or os.getenv("AI_MODEL", "")).strip()
    u = urlparse(url)
    return u.scheme == "https" and bool(u.netloc) and not u.username and not u.password and bool(key) and bool(model)


def _valid_marketing_accounts() -> bool:
    raw = os.getenv("MARKETING_ACCOUNTS_JSON", "").strip()
    if not raw or raw == "{}":
        return False
    try:
        data = json.loads(raw)
        return isinstance(data, dict) and len(data) > 0
    except ValueError:
        return False


def _wa_creds_configured() -> bool:
    ver = os.getenv("WHATSAPP_GRAPH_VERSION", "").strip()
    return bool(
        _present("WHATSAPP_WEBHOOK_VERIFY_TOKEN")
        and _present("WHATSAPP_APP_SECRET")
        and re.fullmatch(r"v[1-9][0-9]*\.[0-9]+", ver)
    )


def _wa_connection_valid(workspace_wa: dict[str, Any] | None) -> tuple[bool, bool, str | None]:
    """Return (valid, expired, reason_detail) for a workspace's stored WhatsApp verification."""
    if not isinstance(workspace_wa, dict):
        return False, False, None
    if workspace_wa.get("status") != "connected":
        return False, False, None
    pid = str(workspace_wa.get("phone_number_id") or "").strip()
    if not pid:
        return False, False, "WhatsApp Phone Number ID is missing."
    waba_id = str(workspace_wa.get("waba_id") or "").strip()
    verified_waba = str(workspace_wa.get("verified_waba_id") or "").strip()
    if not verified_waba or (waba_id and verified_waba != waba_id):
        return False, False, "WhatsApp Business Account (WABA) verification is missing or mismatched."
    cfg_rev = workspace_wa.get("config_revision")
    ver_rev = workspace_wa.get("verified_revision")
    if ver_rev is None or ver_rev != cfg_rev:
        return False, False, "WhatsApp configuration changed after last verification; re-verify connection."
    raw_ts = workspace_wa.get("last_verified_at")
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return False, True, "WhatsApp verification timestamp is missing; re-verify connection."
    try:
        verified_dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
        if verified_dt.tzinfo is None:
            verified_dt = verified_dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return False, True, "WhatsApp verification timestamp is invalid; re-verify connection."
    try:
        max_days = max(1, int(os.getenv("WHATSAPP_VERIFICATION_MAX_AGE_DAYS", "90").strip() or "90"))
    except ValueError:
        max_days = 90
    if datetime.now(timezone.utc) - verified_dt > timedelta(days=max_days):
        return False, True, f"WhatsApp verification is older than {max_days} days; reauthorization required."
    return True, False, None


def provider_readiness(
    *,
    workspace_wa: dict[str, Any] | None = None,
    wa_auth: dict[str, Any] | None = None,
    db_verified: bool = False,
) -> dict[str, dict[str, Any]]:
    """Accurate 6-state readiness taxonomy (missing_config, config_present, locally_validated, provider_verified, external_approval_pending, operational)."""
    if __package__:
        from . import billing, cron_worker, standard_email, telephony
    else:
        import billing, cron_worker, standard_email, telephony

    ai_any = _present("AI_CHAT_COMPLETIONS_URL") or _present("AI_API_KEY") or _present("OPENAI_API_KEY")
    ai_ok = _valid_ai_config()
    ai_state = "locally_validated" if ai_ok else ("config_present" if ai_any else "missing_config")

    voice_any = any(_present(k) for k in ("EXOTEL_ACCOUNT_SID", "EXOTEL_API_KEY", "EXOTEL_API_TOKEN", "SARVAM_API_KEY"))
    try:
        voice_cfg_ok = telephony.cfg() is not None
    except Exception:
        voice_cfg_ok = False
    voice_runtime_ok = telephony.independent_enabled() and voice_cfg_ok and os.name == "posix" and _present("VOICE_RESULT_SPOOL_DIR")
    if voice_runtime_ok and _flag("ENABLE_RC7_EXOTEL_ADAPTER") and _flag("ENABLE_USAGE_GUARD"):
        voice_state = "external_approval_pending"
        voice_label = "Locally validated (Exotel KYC, DLT & controlled call acceptance required)"
    elif voice_cfg_ok:
        voice_state = "locally_validated"
        voice_label = "Adapter validated locally; dispatch flags or POSIX spool pending"
    elif voice_any:
        voice_state = "config_present"
        voice_label = "Incomplete or invalid Exotel/Sarvam configuration"
    else:
        voice_state = "missing_config"
        voice_label = "Exotel & Sarvam AI credentials missing"

    gmail_any = any(_present(k) for k in ("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GMAIL_ENCRYPTION_KEY"))
    gmail_ok = bool(_present("GOOGLE_CLIENT_ID") and _present("GOOGLE_CLIENT_SECRET") and _present("GMAIL_ENCRYPTION_KEY"))
    gmail_state = "external_approval_pending" if gmail_ok else ("config_present" if gmail_any else "missing_config")

    std_any = _present("STANDARD_EMAIL_PROFILES") or _flag("ENABLE_STANDARD_EMAIL")
    try:
        std_ok = _flag("ENABLE_STANDARD_EMAIL") and bool(standard_email.profiles())
    except Exception:
        std_ok = False
    if std_ok and cron_worker.render_free_hosting():
        std_state = "external_approval_pending"
        std_label = "Render Free blocks outbound SMTP ports 25/465/587 — universal IMAP/SMTP blocked until paid Render tier; use HTTPS Gmail/Graph"
    elif cron_worker.render_free_hosting() and std_any:
        std_state = "config_present"
        std_label = "Render Free blocks outbound SMTP ports 25/465/587; universal IMAP/SMTP disabled"
    else:
        std_state = "locally_validated" if std_ok else ("config_present" if std_any else "missing_config")
        std_label = "IMAP/SMTP profiles locally validated" if std_ok else "Standard email disabled or missing profiles"

    mkt_any = _present("MARKETING_ACCOUNTS_JSON") or _present("MARKETING_PUBLIC_URL")
    mkt_accounts = _valid_marketing_accounts()
    if mkt_accounts and _flag("ENABLE_MARKETING_DISPATCH") and _present("MARKETING_PUBLIC_URL"):
        mkt_state = "external_approval_pending"
        mkt_label = "Resend sender/webhook & domain verification required"
    elif mkt_accounts:
        mkt_state = "locally_validated"
        mkt_label = "Marketing account map validated; dispatch flag or public URL pending"
    elif mkt_any:
        mkt_state = "config_present"
        mkt_label = "MARKETING_ACCOUNTS_JSON incomplete or invalid JSON"
    else:
        mkt_state = "missing_config"
        mkt_label = "Marketing accounts not configured"

    wa_any = _present("WHATSAPP_WEBHOOK_VERIFY_TOKEN") or _present("WHATSAPP_APP_SECRET") or _present("WHATSAPP_ACCESS_TOKEN") or _present("WHATSAPP_TENANT_TOKENS_JSON")
    wa_creds = _wa_creds_configured()
    wa_conn_ok, wa_expired, _ = _wa_connection_valid(workspace_wa)
    wa_token_ok = True if wa_auth is None else (bool(wa_auth.get("token_available")) and not bool(wa_auth.get("claimed_by_other")))
    if wa_conn_ok and wa_creds and wa_token_ok:
        wa_state = "provider_verified"
        wa_label = "Meta Graph API WABA & tenant authorization verified for this workspace (Meta template & dispatch controls evaluated separately)"
    elif wa_auth is not None and wa_auth.get("claimed_by_other"):
        wa_state = "external_approval_pending"
        wa_label = "Configured Phone Number ID is not authorized for this workspace"
    elif isinstance(workspace_wa, dict) and workspace_wa.get("status") == "connected" and not wa_token_ok:
        wa_state = "external_approval_pending"
        wa_label = "Tenant-authorized WhatsApp provider credential missing for this workspace"
    elif isinstance(workspace_wa, dict) and workspace_wa.get("status") == "connected" and wa_expired:
        wa_state = "external_approval_pending"
        wa_label = "WhatsApp verification expired; re-verify connection"
    elif wa_creds:
        wa_state = "external_approval_pending"
        wa_label = "Platform webhook configured; workspace Meta verification & template approval pending"
    elif wa_any:
        wa_state = "config_present"
        wa_label = "Incomplete WhatsApp webhook/app configuration"
    else:
        wa_state = "missing_config"
        wa_label = "WhatsApp Business Cloud credentials missing"

    pay_any = any(_present(k) for k in ("BILLDESK_MERCHANT_ID", "BILLDESK_UAT_MERCHANT_ID", "ENABLE_BILLDESK"))
    pay_ok = billing.payment_enabled()
    pay_state = "locally_validated" if pay_ok else ("external_approval_pending" if pay_any else "missing_config")

    push_any = _present("FCM_PROJECT_ID") or _present("GOOGLE_APPLICATION_CREDENTIALS")
    push_file_ok = _present("GOOGLE_APPLICATION_CREDENTIALS") and os.path.isfile(os.getenv("GOOGLE_APPLICATION_CREDENTIALS", ""))
    if _flag("ENABLE_PUSH") and _present("FCM_PROJECT_ID") and push_file_ok:
        push_state = "locally_validated"
        push_label = "Firebase Admin SDK credentials present; device FCM token delivery pending physical test"
    elif push_any:
        push_state = "config_present"
        push_label = "FCM_PROJECT_ID, service account file, or ENABLE_PUSH missing"
    else:
        push_state = "missing_config"
        push_label = "Firebase push credentials not configured"

    web_ok = _present("SUPABASE_URL") and _present("WEBHOOK_MASTER_SECRET")
    if db_verified and web_ok and _flag("ENABLE_PUBLIC_WEBSITE"):
        web_state = "operational"
        web_label = "Database verified & website intake active"
    elif web_ok:
        web_state = "locally_validated"
        web_label = "Supabase & webhook keys validated locally"
    else:
        web_state = "missing_config"
        web_label = "Supabase or webhook secret missing"

    sched_flag = cron_worker.scheduled_enabled()
    sched_sec = cron_worker.secret_configured()
    if sched_flag and sched_sec and db_verified:
        sched_state = "locally_validated"
        sched_label = "Scheduled endpoint & secret validated locally (Supabase pg_cron SQL/Vault status checked below)"
    elif sched_flag or sched_sec or _present("SAGI_CRON_SECRET"):
        sched_state = "config_present"
        sched_label = "Partial scheduler configuration: requires ENABLE_SCHEDULED_EXECUTION=true and >=43 char SAGI_CRON_SECRET"
    else:
        sched_state = "missing_config"
        sched_label = "Scheduled execution disabled; relying on external worker or unconfigured"

    return {
        "scheduler": {"state": sched_state, "label": sched_label},
        "website": {"state": web_state, "label": web_label},
        "ai": {"state": ai_state, "label": "AI endpoint & key format validated locally" if ai_ok else "AI endpoint, key, or model invalid or missing"},
        "email_gmail": {"state": gmail_state, "label": "Google OAuth & encryption keys set; CASA AL1 / mailbox verification required" if gmail_ok else "Gmail OAuth credentials missing or incomplete"},
        "email_imap_smtp": {"state": std_state, "label": std_label},
        "marketing_email": {"state": mkt_state, "label": mkt_label},
        "voice_calls": {"state": voice_state, "label": voice_label},
        "whatsapp": {"state": wa_state, "label": wa_label},
        "payments": {"state": pay_state, "label": "BillDesk JWE/JWS credentials locally validated" if pay_ok else "Merchant onboarding & BillDesk credentials pending"},
        "notifications": {"state": push_state, "label": push_label},
    }


def env_audit_report() -> list[dict[str, Any]]:
    rows = []
    for item in ENV_REGISTRY:
        k = item["key"]
        present = _present(k)
        if k == "AI_API_KEY" and not present and _present("OPENAI_API_KEY"):
            present = True
        rows.append({**item, "present": present})
    return rows


# --- Operator Configuration Completion Center (MFA-protected) ---

class RuntimeConfigUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    key: Literal[
        "ai_model",
        "call_max_duration_sec",
        "retry_max_attempts",
        "maintenance_mode",
        "min_supported_app_version",
        "recommended_app_version",
        "platform_fee_paise",
        "call_minute_paise",
        "email_paise",
        "ai_ktoken_paise",
        "whatsapp_marketing_paise",
        "whatsapp_ai_paise",
        "marketing_email_paise",
    ]
    value: Any
    reason: str = Field(min_length=5, max_length=300)


class ConfigRollback(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    history_id: UUID
    reason: str = Field(min_length=5, max_length=300)


def _scheduler_readiness_summary(providers: dict[str, Any], db_snap: dict[str, Any] | None, *, db_verified: bool) -> dict[str, Any]:
    if __package__:
        from . import cron_worker, operations
    else:
        import cron_worker, operations

    snap = db_snap if isinstance(db_snap, dict) and db_snap.get("result") == "ok" else {}
    sched_report = operations.assess_scheduled(snap)
    cron_obj = snap.get("cron") if isinstance(snap.get("cron"), dict) else {}
    vj = snap.get("voice_journal") if isinstance(snap.get("voice_journal"), dict) else {}
    v_rt = cron_worker.voice_runtime_status()
    v_rt["journal_fresh"] = bool(vj.get("fresh"))
    v_rt["ready"] = bool(v_rt["ready"] and v_rt["journal_fresh"])

    pending_approvals = [
        f"{k}: {v['label']}"
        for k, v in providers.items()
        if isinstance(v, dict) and v.get("state") in ("external_approval_pending", "locally_validated")
    ]
    limitations = [
        "Render Free blocks outbound SMTP ports 25, 465 and 587 (universal IMAP/SMTP restricted; use HTTPS Gmail/Graph/Resend).",
        "Render Free lacks persistent POSIX disks (required for real-time voice transcript spooling) and sleeps after 15m idle (~50-60s cold start).",
        "Render Free includes 750 shared workspace instance hours/month and 512 MB RAM; Supabase Free enforces 500 MB DB, 500K Edge invocations, 5 GB egress, and no automated daily backups.",
        "Zero monthly cost is limited to free-tier allowances and is not guaranteed above platform quotas.",
    ]
    return {
        "scheduler_enabled": cron_worker.scheduled_enabled(),
        "cron_installed": bool(cron_obj.get("installed")) if snap else None,
        "cron_active_jobs": sched_report["cron_active_jobs"] if snap else 0,
        "scheduler_status": sched_report["scheduler_status"] if snap else ("unavailable" if cron_worker.scheduled_enabled() else "disabled"),
        "scheduler_secret_configured": cron_worker.secret_configured(),
        "endpoint_ready": bool(cron_worker.scheduled_enabled() and cron_worker.secret_configured() and db_verified),
        "last_successful_execution": sched_report["last_completed_execution"],
        "last_http_status": sched_report["last_http_status"],
        "last_http_timed_out": sched_report["last_http_timed_out"],
        "last_outcome": sched_report["last_outcome"],
        "mailbox_sync_interval_sec": sched_report["mailbox_sync_interval_sec"],
        "http_timeout_ms": sched_report["http_timeout_ms"],
        "hosting_limitations": limitations,
        "pending_provider_approvals": pending_approvals,
        "voice_runtime_ready": v_rt,
    }


@router.get("/admin/api/config/readiness")
async def admin_config_readiness(authorization: Auth = None):
    await admin.actor(authorization)
    if __package__:
        from . import cron_worker
    else:
        import cron_worker
    cfg = await effective_config()
    db_verified = bool(cfg.get("config_available"))
    providers = provider_readiness(db_verified=db_verified)
    db_snap: dict[str, Any] | None = None
    try:
        if cron_worker.scheduled_enabled():
            await cron_worker.sync_scheduler_config(gmail.core().rpc)
        res = await gmail.core().rpc("rc7_cron_monitoring_snapshot", {})
        if isinstance(res, dict) and res.get("result") == "ok":
            db_snap = res
    except Exception:
        db_snap = None
    sched_readiness = _scheduler_readiness_summary(providers, db_snap, db_verified=db_verified)
    if sched_readiness["endpoint_ready"] and sched_readiness["cron_installed"] and sched_readiness["cron_active_jobs"] > 0:
        st = sched_readiness["scheduler_status"]
        providers["scheduler"] = {
            "state": "operational" if st in ("operational", "idle") else "config_present",
            "label": f"Supabase Cron & Render bounded endpoint status: {st}",
        }
    return gmail.no_cache({
        "result": "ok",
        "providers": providers,
        "scheduler_readiness": sched_readiness,
        "effective_config": cfg,
        "env_registry": env_audit_report(),
        "generated_at": datetime.now().astimezone().isoformat(),
    })


@router.get("/admin/api/config/runtime")
async def admin_get_runtime_config(authorization: Auth = None):
    uid = await admin.actor(authorization)
    res = admin.result(await gmail.core().rpc("rc7_get_platform_config", {"p_actor": uid}))
    if isinstance(res, dict) and isinstance(res.get("config"), dict) and "platform_fee_paise" in res["config"]:
        res["config"]["platform_fee_paise"] = {
            **res["config"]["platform_fee_paise"],
            "read_only": True,
            "note": "Governed by approved INR 750/month subscription policy",
        }
    return res


@router.put("/admin/api/config/runtime")
async def admin_set_runtime_config(body: RuntimeConfigUpdate, authorization: Auth = None):
    uid = await admin.actor(authorization)
    if body.key == "platform_fee_paise":
        raise HTTPException(422, "platform_fee_paise (INR 750/mo) is read-only under approved commercial policy")
    res = await gmail.core().rpc("rc7_set_platform_config", {
        "p_actor": uid,
        "p_key": body.key,
        "p_value": body.value,
        "p_reason": body.reason,
    })
    if isinstance(res, dict) and res.get("result") in ("invalid", "read_only"):
        raise HTTPException(422, res.get("error") or f"Invalid value for {body.key}")
    out = admin.result(res)
    invalidate_config_cache()
    set_cached_override({body.key: body.value})
    return out


@router.post("/admin/api/config/runtime/rollback")
async def admin_rollback_runtime_config(body: ConfigRollback, authorization: Auth = None):
    uid = await admin.actor(authorization)
    res = await gmail.core().rpc("rc7_rollback_platform_config", {
        "p_actor": uid,
        "p_history_id": str(body.history_id),
        "p_reason": body.reason,
    })
    out = admin.result(res)
    invalidate_config_cache()
    return out


# --- Backend-Driven Mobile Capabilities Manifest ---

@router.get("/workspaces/{business}/capabilities")
async def workspace_capabilities(business: UUID, authorization: Auth = None):
    m = gmail.core()
    uid = await m.user_id(authorization)
    summary = await m.rpc("commercial_summary", {"p_user": uid, "p_business": str(business)})
    if not isinstance(summary, dict) or summary.get("result") == "forbidden":
        raise HTTPException(403, "Owner access required")
    wa = await m.rpc("rc7_whatsapp_status", {"p_user": uid, "p_business": str(business)})
    wa_auth = (
        await whatsapp_service.authorize_tenant_phone(m, str(business), str(wa.get("phone_number_id")))
        if isinstance(wa, dict) and wa.get("phone_number_id")
        else None
    )
    cfg = await effective_config(strict=True)
    rates = dict(summary.get("rates") or {})
    rates.setdefault("call_minute_paise", cfg["call_minute_paise"])
    rates.setdefault("email_paise", cfg["email_paise"])
    rates.setdefault("ai_ktoken_paise", cfg["ai_ktoken_paise"])
    rates["whatsapp_marketing_paise"] = cfg["whatsapp_marketing_paise"]
    rates["whatsapp_ai_paise"] = cfg["whatsapp_ai_paise"]
    rates["marketing_email_paise"] = cfg["marketing_email_paise"]
    for item in (summary.get("message_rates") or []):
        if isinstance(item, dict) and item.get("kind") == "whatsapp":
            rates["whatsapp_ai_paise"] = item.get("unit_price_paise", rates["whatsapp_ai_paise"])
        elif isinstance(item, dict) and item.get("kind") == "marketing_email":
            rates["marketing_email_paise"] = item.get("unit_price_paise", rates["marketing_email_paise"])

    return gmail.no_cache({
        "result": "ok",
        "app_version": "1.1.0",
        "min_supported_app_version": str(cfg["min_supported_app_version"]),
        "recommended_app_version": str(cfg["recommended_app_version"]),
        "maintenance_mode": bool(cfg["maintenance_mode"]),
        "effective_runtime": {
            "ai_model": cfg["ai_model"],
            "call_max_duration_sec": cfg["call_max_duration_sec"],
            "retry_max_attempts": cfg["retry_max_attempts"],
        },
        "communication_architecture": {
            "first_line": "call",
            "second_line": ["whatsapp", "email"],
            "third_line": "configurable_followups",
            "orchestrator_mode": "unified",
        },
        "providers": provider_readiness(
            workspace_wa=wa if isinstance(wa, dict) else None,
            wa_auth=wa_auth,
            db_verified=bool(cfg.get("config_available", True)),
        ),
        "workspace_whatsapp": wa if isinstance(wa, dict) else {"status": "not_connected"},
        "pricing": {
            "platform_paise": 75000,
            "rates": rates,
            "message_rates": summary.get("message_rates", {}),
            "currency": "INR",
        },
        "subscription_status": summary.get("status"),
    })


async def _safe_rpc(m, name: str, params: dict[str, Any]) -> dict[str, Any] | None:
    try:
        res = await m.rpc(name, params)
        return res if isinstance(res, dict) else None
    except Exception:
        return None


def _rest_configured(m) -> tuple[str, str] | None:
    cfg_fn = getattr(m, "config", None)
    if not callable(cfg_fn):
        return None
    try:
        url, _, service, _ = cfg_fn()
    except Exception:
        return None
    u = str(url or "").strip().rstrip("/")
    s = str(service or "").strip()
    if not u or not s or not (u.startswith("https://") or u.startswith("http://")):
        return None
    return u, s


def _parse_content_range_total(value: str | None) -> int | None:
    if not value or "/" not in value:
        return None
    tail = value.rsplit("/", 1)[-1].strip()
    return int(tail) if tail.isdigit() else None


async def _rest_get(m, table: str, params: dict[str, str]) -> list[dict[str, Any]] | None:
    cfg = _rest_configured(m)
    if not cfg:
        return None
    url, service = cfg
    try:
        async with httpx.AsyncClient(timeout=6) as client:
            resp = await client.get(
                f"{url}/rest/v1/{table}",
                headers={"apikey": service, "Authorization": f"Bearer {service}"},
                params=params,
            )
            if resp.status_code != 200:
                return None
            data = resp.json()
            return data if isinstance(data, list) else None
    except (httpx.HTTPError, ValueError, TypeError, AttributeError):
        return None


async def _rest_count(m, table: str, params: dict[str, str]) -> int | None:
    cfg = _rest_configured(m)
    if not cfg:
        return None
    url, service = cfg
    try:
        async with httpx.AsyncClient(timeout=6) as client:
            resp = await client.get(
                f"{url}/rest/v1/{table}",
                headers={
                    "apikey": service,
                    "Authorization": f"Bearer {service}",
                    "Prefer": "count=exact",
                    "Range": "0-0",
                },
                params=params,
            )
            if resp.status_code not in (200, 206):
                return None
            return _parse_content_range_total(resp.headers.get("content-range"))
    except (httpx.HTTPError, ValueError, TypeError, AttributeError):
        return None


async def _platform_control_paused(m) -> bool | None:
    rows = await _rest_get(m, "platform_control", {"select": "paused", "id": "eq.true", "limit": "1"})
    if rows is None:
        return None
    if not rows:
        return None
    return bool(rows[0].get("paused"))


async def _workspace_business_record(m, business_id: str) -> dict[str, Any] | None:
    rows = await _rest_get(
        m,
        "businesses",
        {"select": "id,automation_on,admin_suspended,retained_workspace", "id": f"eq.{business_id}", "limit": "1"},
    )
    if not rows:
        return None
    return rows[0] if isinstance(rows[0], dict) else None


async def _workspace_knowledge_present(m, business_id: str) -> bool | None:
    rows = await _rest_get(
        m,
        "knowledge_entries",
        {"select": "id,content", "business_id": f"eq.{business_id}", "limit": "10"},
    )
    if rows is None:
        return None
    return any(bool(str(r.get("content") or "").strip()) for r in rows if isinstance(r, dict))


async def _tenant_pending_jobs(m, business_id: str) -> int | None:
    """Count pending queued/in-flight work strictly for one workspace; return None if unavailable."""
    followup_cnt, mkt_cnt, calls_cnt, orders_cnt = await asyncio.gather(
        _rest_count(
            m,
            "rc7_followup_jobs",
            {"select": "id", "business_id": f"eq.{business_id}", "status": "in.(scheduled,claimed,dispatching)"},
        ),
        _rest_count(
            m,
            "marketing_jobs",
            {
                "select": "id,marketing_campaigns!inner(id)",
                "business_id": f"eq.{business_id}",
                "state": "eq.scheduled",
                "marketing_campaigns.cancelled": "is.false",
                "marketing_campaigns.rc7_approval_hash": "not.is.null",
            },
        ),
        _rest_count(
            m,
            "calls",
            {"select": "id", "business_id": f"eq.{business_id}", "status": "in.(held,dialing,in-progress)"},
        ),
        _rest_count(
            m,
            "billing_orders",
            {"select": "id", "business_id": f"eq.{business_id}", "status": "in.(reserved,ready)"},
        ),
    )
    parts = (followup_cnt, mkt_cnt, calls_cnt, orders_cnt)
    if any(p is None for p in parts):
        return None
    return sum(int(p) for p in parts if p is not None)


async def _tenant_wa_template_evidence(m, business_id: str, wa: dict[str, Any] | None) -> dict[str, Any]:
    rows = await _rest_get(
        m,
        "rc7_whatsapp_templates",
        {"select": "id,purpose,approved,approval_source,meta_status", "business_id": f"eq.{business_id}"},
    )
    if rows is not None:
        approved = [
            r
            for r in rows
            if isinstance(r, dict)
            and r.get("approved") is True
            and str(r.get("meta_status") or "").upper() == "APPROVED"
            and r.get("purpose") in ("service", "utility")
            and r.get("approval_source") in ("meta_graph_verified", "admin_provisioned")
        ]
        return {"available": True, "approved_count": len(approved)}
    if isinstance(wa, dict) and "approved_templates_count" in wa:
        raw = wa.get("approved_templates_count")
        if raw is None:
            return {"available": False, "approved_count": None}
        try:
            return {"available": True, "approved_count": max(0, int(raw))}
        except (TypeError, ValueError):
            return {"available": False, "approved_count": None}
    return {"available": False, "approved_count": None}


async def _tenant_push_state(m, business_id: str) -> dict[str, Any]:
    settings_rows, active_devices, verified_deliveries = await asyncio.gather(
        _rest_get(
            m,
            "notification_settings",
            {"select": "push_enabled,daily_enabled", "business_id": f"eq.{business_id}", "limit": "1"},
        ),
        _rest_count(
            m,
            "notification_devices",
            {"select": "id", "business_id": f"eq.{business_id}", "active": "is.true"},
        ),
        _rest_count(
            m,
            "notification_deliveries",
            {
                "select": "event_id,notification_devices!inner(business_id)",
                "notification_devices.business_id": f"eq.{business_id}",
                "status": "eq.accepted",
            },
        ),
    )
    if settings_rows is None or active_devices is None:
        return {"available": False, "push_enabled": None, "active_devices": None, "verified_deliveries": verified_deliveries}
    push_on = bool(settings_rows[0].get("push_enabled")) if settings_rows and isinstance(settings_rows[0], dict) else False
    return {
        "available": True,
        "push_enabled": push_on,
        "active_devices": active_devices,
        "verified_deliveries": verified_deliveries,
    }


def _classify_worker_execution(
    health: dict[str, Any] | None,
    *,
    worker_snap: dict[str, Any] | None = None,
    maintenance_mode: bool = False,
    platform_paused: bool = False,
    config_available: bool = True,
    pending_jobs: int | None = None,
) -> dict[str, Any]:
    """Return sanitized continuous-worker availability without exposing global timestamps or platform job counts."""
    base = {
        "execution_mode": "continuous_worker",
        "last_tick_at": None,
        "last_completed_at": None,
        "last_http_status": None,
        "pending_jobs": pending_jobs,
        "execution_delay_seconds": None,
    }
    if maintenance_mode or not config_available:
        return {
            **base,
            "state": "maintenance" if maintenance_mode else "unavailable",
            "badge": "Maintenance" if maintenance_mode else "Unavailable",
            "detail": "Platform is in maintenance mode; background execution is paused." if maintenance_mode else "Runtime configuration could not be verified.",
            "platform_execution_available": False,
        }
    if platform_paused:
        return {
            **base,
            "state": "paused",
            "badge": "Paused",
            "detail": "Platform control has paused background execution.",
            "platform_execution_available": False,
        }

    worker = health.get("worker") if isinstance(health, dict) and isinstance(health.get("worker"), dict) else None
    fresh: bool | None = None
    if worker and worker.get("last_tick"):
        try:
            tick_ms = datetime.fromisoformat(str(worker["last_tick"]).replace("Z", "+00:00")).timestamp() * 1000
            fresh = (time.time() * 1000 - tick_ms) < 180000
        except ValueError:
            fresh = False
    elif isinstance(worker_snap, dict) and "age_seconds" in worker_snap:
        age = worker_snap.get("age_seconds")
        lease_valid = bool(worker_snap.get("lease_valid", True))
        if isinstance(age, (int, float)):
            fresh = lease_valid and age < 180

    if fresh is None:
        return {
            **base,
            "state": "unavailable",
            "badge": "Unavailable",
            "detail": "Continuous background worker availability cannot be verified right now.",
            "platform_execution_available": False,
        }
    return {
        **base,
        "state": "operational" if fresh else "delayed",
        "badge": "Healthy" if fresh else "Heartbeat stale",
        "detail": "Continuous background worker is active." if fresh else "Continuous background worker heartbeat is stale.",
        "platform_execution_available": bool(fresh),
    }


def _classify_scheduled_execution(
    snap: dict[str, Any] | None,
    *,
    maintenance_mode: bool = False,
    platform_paused: bool = False,
    config_available: bool = True,
    pending_jobs: int | None = None,
) -> dict[str, Any]:
    """Return sanitized scheduled-execution availability without leaking cross-tenant job counts or global timestamps."""
    if __package__:
        from . import cron_worker, operations
    else:
        import cron_worker, operations

    sched_flag = cron_worker.scheduled_enabled()
    base = {
        "execution_mode": "scheduled" if sched_flag else "disabled",
        "last_tick_at": None,
        "last_completed_at": None,
        "last_http_status": None,
        "pending_jobs": pending_jobs,
        "execution_delay_seconds": None,
    }
    if not config_available:
        return {
            **base,
            "state": "unavailable",
            "badge": "Scheduled · Unavailable",
            "detail": "Platform runtime configuration is unavailable.",
            "platform_execution_available": False,
        }
    if maintenance_mode:
        return {
            **base,
            "state": "maintenance",
            "badge": "Scheduled · Paused",
            "detail": "Platform is in maintenance mode; scheduled outreach is paused.",
            "platform_execution_available": False,
        }
    if platform_paused:
        return {
            **base,
            "state": "paused",
            "badge": "Scheduled · Paused",
            "detail": "Platform control has paused scheduled execution.",
            "platform_execution_available": False,
        }

    if not sched_flag:
        return {
            **base,
            "state": "disabled",
            "badge": "Scheduled · Disabled",
            "detail": "Scheduled execution is disabled on the backend.",
            "platform_execution_available": False,
        }

    if not isinstance(snap, dict) or snap.get("result") != "ok":
        return {
            **base,
            "state": "unavailable",
            "badge": "Scheduled · Unavailable",
            "detail": "Scheduled execution availability cannot be verified right now.",
            "platform_execution_available": False,
        }

    mode, state, _, _ = operations.classify_execution(snap)
    effective_mode = "scheduled" if mode in ("scheduled", "unavailable", "disabled") else mode
    labels = {
        "operational": ("Scheduled · Operational", "Platform scheduled execution is active."),
        "idle": ("Scheduled · Idle", "Platform scheduled execution is active and ready; no overdue work is waiting."),
        "paused": ("Scheduled · Paused", "Platform control has paused scheduled execution."),
        "maintenance": ("Scheduled · Paused", "Platform is in maintenance mode; scheduled outreach is paused."),
        "disabled": ("Scheduled · Disabled", "Scheduled execution is currently disabled."),
        "delayed": ("Scheduled · Delayed", "Scheduled execution is currently delayed."),
        "degraded": ("Scheduled · Degraded", "Scheduled execution reported an operational issue."),
        "unavailable": ("Scheduled · Unavailable", "Scheduled execution engine is currently unavailable."),
    }
    badge, detail = labels.get(state, (f"Scheduled · {state}", "Scheduled execution status updated."))
    return {
        **base,
        "execution_mode": effective_mode,
        "state": state,
        "badge": badge,
        "detail": detail,
        "platform_execution_available": state in ("operational", "idle"),
    }


def _evaluate_whatsapp_readiness(
    *,
    wa: dict[str, Any] | None,
    wa_auth: dict[str, Any] | None,
    wa_templates: dict[str, Any],
    execution_available: bool,
    maint: bool,
    config_available: bool,
    platform_paused: bool,
    admin_blocked: bool,
    billing_eligible: bool,
    auto_on: bool | None,
) -> dict[str, Any]:
    """Compute canonical WhatsApp integration readiness separating config, tenant auth, Meta verification/templates, and dispatch permission."""
    creds_ok = _wa_creds_configured()
    pid = str(wa.get("phone_number_id") or "").strip() if isinstance(wa, dict) else ""
    wa_st = str(wa.get("status") or "not_connected") if isinstance(wa, dict) else "not_connected"
    linked = bool(wa_st != "not_connected" and pid)
    claimed_by_other = bool(wa_auth and wa_auth.get("claimed_by_other"))
    authorized = bool(linked and wa_auth and wa_auth.get("token_available") and not claimed_by_other)
    wa_conn_ok, wa_expired, wa_conn_reason = _wa_connection_valid(wa)
    verified = bool(wa_conn_ok and authorized and creds_ok)
    tmpl_available = bool(wa_templates.get("available"))
    tmpl_ok = bool(tmpl_available and (wa_templates.get("approved_count") or 0) > 0)
    usage_guard_ok = _flag("ENABLE_USAGE_GUARD")
    available = bool(creds_ok and authorized and execution_available and not maint and config_available and not platform_paused and not admin_blocked)
    dispatch_ok = bool(usage_guard_ok and billing_eligible and (auto_on is not False) and available)
    operational = bool(linked and authorized and verified and tmpl_ok and dispatch_ok)

    base = {
        "linked": linked,
        "configured": bool(linked and creds_ok),
        "authorized": authorized,
        "verified": verified,
        "available": available,
        "operational": operational,
        "meta_templates_approved": tmpl_ok if tmpl_available else None,
        "status": wa_st,
    }

    if not isinstance(wa, dict) or wa.get("result") != "ok":
        return {**base, "state": "unavailable", "badge": "Unavailable", "reason_category": "unavailable_infrastructure", "detail": "WhatsApp workspace configuration is temporarily unavailable."}
    if not creds_ok:
        return {**base, "state": "disabled", "badge": "Disabled", "reason_category": "missing_credentials", "detail": "WhatsApp Business Cloud API webhook, app secret, or Graph API version credentials are not configured."}
    if not linked:
        return {**base, "state": "action_required", "badge": "Not connected", "reason_category": "action_required", "detail": "Save your WhatsApp Business number and Phone Number ID in Connected services."}
    if claimed_by_other:
        return {**base, "state": "reauth_required", "badge": "Unauthorized", "reason_category": "action_required", "detail": "Configured Phone Number ID is already bound to another workspace and cannot be used here."}
    if wa_st == "reauth_required" or wa_expired:
        return {**base, "state": "reauth_required", "badge": "Reauth required", "reason_category": "action_required", "detail": wa_conn_reason or "WhatsApp authorization expired. Open WhatsApp settings to verify again."}
    if not authorized:
        if wa_auth is None:
            return {**base, "state": "unavailable", "badge": "Unavailable", "reason_category": "unavailable_infrastructure", "detail": "Unable to verify tenant-specific WhatsApp authorization right now."}
        return {**base, "state": "reauth_required", "badge": "Reauth required", "reason_category": "missing_credentials", "detail": "No tenant-authorized WhatsApp access token or active provisioning binding exists for this workspace."}
    if wa_st == "pending_approval" or not wa_conn_ok:
        return {
            **base,
            "state": "approval_pending" if wa_st == "pending_approval" else "linked",
            "badge": "Approval pending" if wa_st == "pending_approval" else "Verify needed",
            "reason_category": "pending_approval",
            "detail": wa_conn_reason or "WhatsApp identifiers saved and authorized; tap Verify connection to confirm WABA with Meta Graph API.",
        }
    if not tmpl_available:
        return {**base, "state": "unavailable", "badge": "Unavailable", "reason_category": "unavailable_infrastructure", "detail": "WhatsApp number is verified, but approved Meta template availability could not be checked."}
    if not tmpl_ok:
        return {**base, "state": "approval_pending", "badge": "Approval pending", "reason_category": "pending_approval", "detail": "WhatsApp Business number verified, but an approved Meta service or utility template is required before messaging."}
    if maint or not config_available:
        return {**base, "state": "paused", "badge": "Paused", "reason_category": "unavailable_infrastructure", "detail": "WhatsApp is verified, but platform maintenance mode is active."}
    if platform_paused or admin_blocked:
        return {**base, "state": "paused", "badge": "Paused", "reason_category": "unavailable_infrastructure", "detail": "WhatsApp is verified, but platform or workspace outreach is paused."}
    if not usage_guard_ok:
        return {**base, "state": "paused", "badge": "Paused", "reason_category": "pending_approval", "detail": "WhatsApp is verified and templates are approved, while metered dispatch guard is disabled on the server."}
    if not billing_eligible:
        return {**base, "state": "paused", "badge": "Billing required", "reason_category": "action_required", "detail": "WhatsApp is verified and templates are approved, but an active or complimentary subscription is required for dispatch."}
    if auto_on is False:
        return {**base, "state": "paused", "badge": "Paused", "reason_category": "ready", "detail": "WhatsApp is verified and approved, while workspace automation is paused."}
    if not execution_available:
        return {**base, "state": "unavailable", "badge": "Unavailable", "reason_category": "unavailable_infrastructure", "detail": "WhatsApp is verified, but platform execution engine is currently unavailable."}
    return {**base, "state": "operational", "badge": "Operational", "reason_category": "ready", "detail": f"{wa.get('display_number') or 'WhatsApp Business number'} verified, authorized, and operational."}


def _compute_workspace_readiness(
    *,
    cfg: dict[str, Any],
    execution: dict[str, Any],
    providers: dict[str, dict[str, Any]],
    health: dict[str, Any],
    mailbox: dict[str, Any] | None,
    mon: dict[str, Any] | None,
    web_hook: dict[str, Any] | None,
    web_pub: dict[str, Any] | None,
    wa: dict[str, Any] | None,
    wa_auth: dict[str, Any] | None,
    wa_templates: dict[str, Any],
    summary: dict[str, Any] | None,
    verify_data: dict[str, Any] | None,
    push_state: dict[str, Any],
    platform_paused: bool,
    biz_rec: dict[str, Any] | None,
    knowledge_ok: bool | None,
) -> dict[str, Any]:
    """Build single authoritative per-workspace readiness payload from preloaded tenant + platform state."""
    if __package__:
        from . import automation, billing, cron_worker, email_health as eh, notifications, telephony
    else:
        import automation, billing, cron_worker, email_health as eh, notifications, telephony

    config_available = bool(cfg.get("config_available", True))
    maint = bool(cfg.get("maintenance_mode")) or (not config_available)
    execution_available = bool(execution.get("platform_execution_available"))
    admin_blocked = bool(biz_rec and (biz_rec.get("admin_suspended") or biz_rec.get("retained_workspace")))
    if "automation_enabled" in health:
        auto_on = bool(health.get("automation_enabled"))
    elif biz_rec and "automation_on" in biz_rec:
        auto_on = bool(biz_rec.get("automation_on"))
    else:
        auto_on = False

    summary_ok = isinstance(summary, dict) and summary.get("result") == "ok" and bool(summary.get("status"))
    sub_status = str(summary["status"]) if summary_ok else None
    billing_eligible = bool(summary_ok and sub_status in ("active", "complimentary"))
    usage_guard_ok = _flag("ENABLE_USAGE_GUARD")

    # --- Authoritative Email Status ---
    mb = mailbox if isinstance(mailbox, dict) and mailbox.get("result") == "ok" else {}
    mon_ok = isinstance(mon, dict) and mon.get("result") == "ok"
    mon_health = mon.get("health") if mon_ok else None
    mon_reason = mon.get("reason") if mon_ok else None
    mb_email = mb.get("email")
    mb_confirmed = bool(mb.get("confirmed"))
    mb_pending = bool(mb.get("pending"))
    mb_provider = str(mb.get("provider") or "").strip().lower()
    if mb_provider in ("microsoft", "outlook"):
        provider_auto_ok = automation.live_auto() and _flag("ENABLE_MICROSOFT_EMAIL") and _flag("ENABLE_MICROSOFT_AUTO_EMAIL") and _present("MICROSOFT_CLIENT_ID") and _present("MICROSOFT_CLIENT_SECRET")
    elif mb_provider in ("standard", "imap", "smtp", "imap_smtp"):
        provider_auto_ok = automation.live_auto() and _flag("ENABLE_STANDARD_EMAIL") and _flag("ENABLE_STANDARD_AUTO_EMAIL") and (not cron_worker.render_free_hosting())
    else:
        provider_auto_ok = automation.live_auto()

    any_email_server = bool(
        providers["email_gmail"]["state"] != "missing_config"
        or (_present("MICROSOFT_CLIENT_ID") and _present("MICROSOFT_CLIENT_SECRET") and _flag("ENABLE_MICROSOFT_EMAIL"))
        or providers["email_imap_smtp"]["state"] == "locally_validated"
    )
    email_verified = bool(mb_email and mb_confirmed and mon_health == "healthy")
    email_authorized = bool(email_verified and not admin_blocked)
    email_available = bool(any_email_server and provider_auto_ok and usage_guard_ok and execution_available and not maint and not platform_paused and not admin_blocked)
    email_operational = bool(email_verified and email_authorized and email_available and billing_eligible and auto_on)

    if not mb_email and not mb_pending:
        if not any_email_server:
            email_entry = {
                "state": "disabled", "badge": "Disabled", "reason_category": "missing_credentials",
                "linked": False, "configured": False, "authorized": False, "verified": False, "available": False, "operational": False,
                "email": None, "last_sync_at": None, "checked_at": None,
                "detail": "Email OAuth provider credentials are not configured on the server yet.",
            }
        else:
            email_entry = {
                "state": "action_required", "badge": "Not connected", "reason_category": "action_required",
                "linked": False, "configured": False, "authorized": False, "verified": False, "available": False, "operational": False,
                "email": None, "last_sync_at": None, "checked_at": None,
                "detail": "Connect Gmail, Outlook, or business mail to sync replies and follow up.",
            }
    elif mb_pending and not mb_email:
        email_entry = {
            "state": "action_required", "badge": "Action required", "reason_category": "action_required",
            "linked": False, "configured": False, "authorized": False, "verified": False, "available": False, "operational": False,
            "email": None, "last_sync_at": None, "checked_at": None,
            "detail": "Finish signing in with your email provider in the browser, then tap Refresh connection.",
        }
    elif mb_email and not mb_confirmed:
        email_entry = {
            "state": "linked", "badge": "Action required", "reason_category": "action_required",
            "linked": False, "configured": False, "authorized": False, "verified": False, "available": False, "operational": False,
            "email": mb_email, "last_sync_at": mb.get("last_sync_at"), "checked_at": None,
            "detail": f"Mailbox {mb_email} signed in. Confirm it in Email settings to finish linking.",
        }
    elif mon_health == "attention":
        reason_msg = eh.MESSAGES.get(mon_reason, "Mailbox authorization needs attention.")
        email_entry = {
            "state": "reauth_required", "badge": "Action required", "reason_category": "action_required",
            "linked": True, "configured": any_email_server, "authorized": False, "verified": False, "available": False, "operational": False,
            "email": mb_email, "last_sync_at": mb.get("last_sync_at"), "checked_at": mon.get("checked_at"),
            "detail": reason_msg,
        }
    elif mon_health == "healthy":
        if maint or platform_paused or admin_blocked:
            email_state, email_badge, email_cat = "paused", "Paused", "unavailable_infrastructure"
            email_detail = f"{mb_email} access is verified, while platform or workspace email dispatch is paused."
        elif not execution_available:
            email_state, email_badge, email_cat = "unavailable", "Unavailable", "unavailable_infrastructure"
            email_detail = f"{mb_email} access is verified, while the execution engine is currently unavailable."
        elif not (provider_auto_ok and usage_guard_ok):
            email_state, email_badge, email_cat = "verified", "Verified", "pending_approval"
            email_detail = f"{mb_email} access is verified. Automatic outbound email sending is disabled in server rollout controls."
        elif not billing_eligible:
            email_state, email_badge, email_cat = "paused", "Billing required", "action_required"
            email_detail = f"{mb_email} access is verified. Activate an active or complimentary subscription for autonomous email replies."
        elif not auto_on:
            email_state, email_badge, email_cat = "paused", "Paused", "ready"
            email_detail = f"{mb_email} access is verified, while workspace automation is paused."
        else:
            email_state, email_badge, email_cat = "operational", "Operational", "ready"
            email_detail = f"{mb_email} linked, verified, and operational for autonomous replies."
        email_entry = {
            "state": email_state, "badge": email_badge, "reason_category": email_cat,
            "linked": True, "configured": any_email_server, "authorized": email_authorized, "verified": True, "available": email_available, "operational": email_operational,
            "email": mb_email, "last_sync_at": mb.get("last_sync_at"), "checked_at": mon.get("checked_at"),
            "detail": email_detail,
        }
    else:
        email_entry = {
            "state": "linked", "badge": "Linked", "reason_category": "action_required",
            "linked": True, "configured": any_email_server, "authorized": False, "verified": False, "available": False, "operational": False,
            "email": mb_email, "last_sync_at": mb.get("last_sync_at"), "checked_at": mon.get("checked_at") if mon_ok else None,
            "detail": f"{mb_email} is linked to this workspace. Run Check connection in Email settings to verify token access.",
        }

    # --- Authoritative Website Status ---
    pub_site = web_pub.get("site") if isinstance(web_pub, dict) and isinstance(web_pub.get("site"), dict) else None
    pub_on = bool(pub_site and pub_site.get("enabled"))
    hook_on = bool(isinstance(web_hook, dict) and web_hook.get("enabled"))
    web_last = health.get("website_last_event")
    master_ok = len(os.getenv("WEBHOOK_MASTER_SECRET", "").strip()) >= 43
    pub_flag_ok = _flag("ENABLE_PUBLIC_WEBSITE")
    custom_domain = str((pub_site or {}).get("custom_domain") or "").strip()
    custom_domain_verified = bool((pub_site or {}).get("verified_at")) if custom_domain else True
    pub_usable = bool(pub_on and pub_flag_ok and custom_domain_verified)
    hook_usable = bool(hook_on and master_ok)
    web_linked = bool(pub_on or hook_on)
    web_verified = bool(((pub_site and (pub_site.get("verified_at") or pub_site.get("installed_at"))) or web_last or hook_usable) and (not custom_domain or custom_domain_verified))
    web_available = bool((pub_usable or hook_usable) and not maint and not admin_blocked)
    web_operational = bool(web_linked and web_verified and web_available)

    if pub_on or hook_on:
        if maint or admin_blocked:
            web_state, web_badge, web_cat = "paused", "Paused", "unavailable_infrastructure"
            web_detail = "Website intake is configured, while maintenance mode or workspace suspension is active."
        elif custom_domain and not custom_domain_verified and not hook_usable:
            web_state, web_badge, web_cat = "action_required", "Verify domain", "action_required"
            web_detail = f"Verify DNS records for custom domain {custom_domain} in Website settings."
        elif not (pub_usable or hook_usable):
            web_state, web_badge, web_cat = "disabled", "Disabled", "unavailable_infrastructure"
            web_detail = "Website configuration is saved, while public intake flags or webhook master secret are disabled on the server."
        elif not web_verified:
            web_state, web_badge, web_cat = "linked", "Linked", "ready"
            web_detail = "Website form or webhook is connected and awaiting verification or first enquiry."
        else:
            web_state, web_badge, web_cat = "operational", "Operational", "ready"
            web_detail = "Website form or webhook is connected and accepting enquiries."
        web_entry = {
            "state": web_state, "badge": web_badge, "reason_category": web_cat,
            "linked": True, "configured": web_linked, "authorized": not admin_blocked, "verified": web_verified, "available": web_available, "operational": web_operational,
            "last_event_at": web_last, "detail": web_detail,
        }
    elif not pub_flag_ok and not master_ok:
        web_entry = {
            "state": "disabled", "badge": "Disabled", "reason_category": "unavailable_infrastructure",
            "linked": False, "configured": False, "authorized": False, "verified": False, "available": False, "operational": False,
            "last_event_at": web_last, "detail": "Public website intake and webhook secrets are currently disabled on the server.",
        }
    else:
        web_entry = {
            "state": "action_required", "badge": "Not connected", "reason_category": "action_required",
            "linked": False, "configured": pub_flag_ok or master_ok, "authorized": not admin_blocked, "verified": False, "available": False, "operational": False,
            "last_event_at": web_last, "detail": "Create a hosted enquiry form or embed script in Website settings.",
        }

    # --- Authoritative Calling / Voice Status ---
    v_prov = providers["voice_calls"]
    v_rt = cron_worker.voice_runtime_status()
    calling_approved = bool(isinstance(verify_data, dict) and verify_data.get("calling_approved"))
    voice_cfg_ok = v_prov["state"] != "missing_config"
    voice_flags_ok = bool(v_rt["ready"] and telephony.independent_enabled() and _flag("ENABLE_RC7_EXOTEL_ADAPTER") and usage_guard_ok)
    voice_available = bool(voice_cfg_ok and voice_flags_ok and execution_available and not maint and not platform_paused and not admin_blocked)
    voice_operational = bool(calling_approved and voice_available and billing_eligible and auto_on)

    if not voice_cfg_ok:
        calls_entry = {
            "state": "disabled", "badge": "Disabled", "reason_category": "missing_credentials",
            "linked": False, "configured": False, "authorized": False, "verified": False, "available": False, "operational": False,
            "detail": "Live calling is unavailable because telephony and speech provider credentials are not set on the server. Calling hours & DNC preferences can still be saved.",
        }
    elif not voice_flags_ok:
        why = (
            "persistent voice storage and live voice execution require a dedicated POSIX worker runtime"
            if not (v_rt["posix_platform"] and v_rt["spool_configured"])
            else "live calling dispatch or usage-guard flags are disabled on the server"
        )
        calls_entry = {
            "state": "disabled", "badge": "Disabled", "reason_category": "unavailable_infrastructure",
            "linked": calling_approved, "configured": True, "authorized": calling_approved, "verified": calling_approved, "available": False, "operational": False,
            "detail": f"Live AI calls are disabled ({why}). Calling hours and Do Not Call rules can still be configured.",
        }
    elif not calling_approved:
        calls_entry = {
            "state": "approval_pending", "badge": "Approval pending", "reason_category": "pending_approval",
            "linked": True, "configured": True, "authorized": False, "verified": False, "available": False, "operational": False,
            "detail": "Complete Business verification in Settings so EngineerDesk can approve live AI calling.",
        }
    elif maint or platform_paused or admin_blocked:
        calls_entry = {
            "state": "paused", "badge": "Paused", "reason_category": "unavailable_infrastructure",
            "linked": True, "configured": True, "authorized": True, "verified": True, "available": False, "operational": False,
            "detail": "AI calling is verified, while platform maintenance, global pause, or workspace suspension is active.",
        }
    elif not execution_available:
        calls_entry = {
            "state": "unavailable", "badge": "Unavailable", "reason_category": "unavailable_infrastructure",
            "linked": True, "configured": True, "authorized": True, "verified": True, "available": False, "operational": False,
            "detail": "AI calling is verified, while the execution engine is currently unavailable.",
        }
    elif not billing_eligible:
        calls_entry = {
            "state": "paused", "badge": "Billing required", "reason_category": "action_required",
            "linked": True, "configured": True, "authorized": True, "verified": True, "available": True, "operational": False,
            "detail": "AI calling is verified, but an active or complimentary subscription is required for live calls.",
        }
    elif not auto_on:
        calls_entry = {
            "state": "paused", "badge": "Paused", "reason_category": "ready",
            "linked": True, "configured": True, "authorized": True, "verified": True, "available": True, "operational": False,
            "detail": "AI calling is approved and ready, while workspace automation is paused.",
        }
    else:
        calls_entry = {
            "state": "operational", "badge": "Operational", "reason_category": "ready",
            "linked": True, "configured": True, "authorized": True, "verified": True, "available": True, "operational": True,
            "detail": "AI calling runtime and KYC verification are active within configured calling hours.",
        }

    # --- Authoritative WhatsApp Status ---
    wa_entry = _evaluate_whatsapp_readiness(
        wa=wa,
        wa_auth=wa_auth,
        wa_templates=wa_templates,
        execution_available=execution_available,
        maint=maint,
        config_available=config_available,
        platform_paused=platform_paused,
        admin_blocked=admin_blocked,
        billing_eligible=billing_eligible,
        auto_on=auto_on,
    )

    # --- Authoritative Notifications Status ---
    push_prov = providers["notifications"]
    server_push_ok = push_prov["state"] == "locally_validated"
    push_avail = bool(push_state.get("available"))
    push_enabled_ws = bool(push_state.get("push_enabled")) if push_avail else False
    active_devs = push_state.get("active_devices")
    verified_delivs = push_state.get("verified_deliveries")
    fcm_verified = bool(push_avail and push_enabled_ws and (active_devs or 0) > 0 and isinstance(verified_delivs, int) and verified_delivs > 0)

    if not server_push_ok:
        push_entry = {
            "state": "disabled", "badge": "Disabled",
            "reason_category": "missing_credentials" if push_prov["state"] == "config_present" else "unavailable_infrastructure",
            "linked": False, "configured": False, "authorized": False, "verified": False, "available": False, "operational": False,
            "active_devices": None, "detail": push_prov["label"],
        }
    elif not push_avail:
        push_entry = {
            "state": "unavailable", "badge": "Unavailable", "reason_category": "unavailable_infrastructure",
            "linked": notifications.push_enabled(), "configured": False, "authorized": False, "verified": False, "available": False, "operational": False,
            "active_devices": None, "detail": "Push server credentials are present, but workspace notification settings and registered devices could not be verified.",
        }
    elif not push_enabled_ws:
        push_entry = {
            "state": "disabled", "badge": "Paused", "reason_category": "action_required",
            "linked": False, "configured": False, "authorized": False, "verified": fcm_verified, "available": execution_available and not maint and not platform_paused, "operational": False,
            "active_devices": active_devs, "detail": "Push notifications are turned off in Notification settings.",
        }
    elif (active_devs or 0) == 0:
        push_entry = {
            "state": "action_required", "badge": "No devices", "reason_category": "action_required",
            "linked": True, "configured": False, "authorized": not admin_blocked, "verified": False, "available": execution_available and not maint and not platform_paused, "operational": False,
            "active_devices": 0, "detail": "Push notifications are enabled, but no active mobile device is registered for this workspace.",
        }
    elif maint or platform_paused or admin_blocked:
        push_entry = {
            "state": "paused", "badge": "Paused", "reason_category": "unavailable_infrastructure",
            "linked": True, "configured": True, "authorized": False, "verified": fcm_verified, "available": False, "operational": False,
            "active_devices": active_devs, "detail": "Push devices are registered, while platform maintenance or pause is active.",
        }
    elif not execution_available:
        push_entry = {
            "state": "unavailable", "badge": "Unavailable", "reason_category": "unavailable_infrastructure",
            "linked": True, "configured": True, "authorized": True, "verified": fcm_verified, "available": False, "operational": False,
            "active_devices": active_devs, "detail": "Push devices are registered, while the platform execution engine is currently unavailable.",
        }
    elif not fcm_verified:
        push_entry = {
            "state": "approval_pending", "badge": "Unverified", "reason_category": "pending_approval",
            "linked": True, "configured": True, "authorized": True, "verified": False, "available": True, "operational": False,
            "active_devices": active_devs, "detail": f"Push notifications configured for {active_devs} active device(s); live FCM delivery has not yet been confirmed.",
        }
    else:
        push_entry = {
            "state": "operational", "badge": "Operational", "reason_category": "ready",
            "linked": True, "configured": True, "authorized": True, "verified": True, "available": True, "operational": True,
            "active_devices": active_devs, "detail": f"Push notifications operational across {active_devs} active device(s).",
        }

    # --- Authoritative Billing Status ---
    pay_ok = billing.payment_enabled()
    if not summary_ok:
        billing_entry = {
            "state": "unavailable", "badge": "Unavailable", "reason_category": "unavailable_infrastructure",
            "linked": False, "configured": False, "authorized": False, "verified": False, "available": False, "operational": False,
            "checkout_enabled": pay_ok, "rates_available": False, "platform_paise": 75000,
            "detail": "Commercial billing summary is temporarily unavailable.",
        }
    else:
        assert sub_status is not None
        rates = summary.get("rates") if isinstance(summary, dict) else None
        rates_ok = isinstance(rates, dict) and len(rates) > 0
        bill_operational = bool(billing_eligible and rates_ok and usage_guard_ok and not admin_blocked)
        if not billing_eligible:
            bill_state = "action_required"
            bill_badge = sub_status.replace("_", " ").capitalize()
            bill_cat = "action_required" if pay_ok else "missing_credentials"
            bill_detail = f"Subscription is {sub_status.replace('_', ' ')} · ₹750.00/month + metered usage."
        elif not usage_guard_ok or not rates_ok:
            bill_state = "verified"
            bill_badge = "Metering paused" if not usage_guard_ok else "Rates unavailable"
            bill_cat = "pending_approval"
            bill_detail = (
                "Subscription is active, while metered usage guard is disabled on the server."
                if not usage_guard_ok
                else "Subscription is active, while metered usage rate schedule is unavailable."
            )
        else:
            bill_state = "operational"
            bill_badge = "Complimentary" if sub_status == "complimentary" else "Active"
            bill_cat = "ready"
            bill_detail = f"Subscription {sub_status.replace('_', ' ')} · ₹750.00/month + metered usage."
        billing_entry = {
            "state": bill_state, "badge": bill_badge, "reason_category": bill_cat,
            "linked": True, "configured": True, "authorized": billing_eligible, "verified": billing_eligible,
            "available": bool(pay_ok or billing_eligible), "operational": bill_operational,
            "checkout_enabled": pay_ok, "rates_available": rates_ok, "platform_paise": 75000, "detail": bill_detail,
        }

    # --- Authoritative Automation Status (strictly separates config, preference, execution availability, channel auth & dispatch permission) ---
    channel_authorized = any(ch["authorized"] for ch in (email_entry, calls_entry, wa_entry))
    channel_dispatch_permitted = any(ch["operational"] for ch in (email_entry, calls_entry, wa_entry))
    any_channel_configured = any(ch["linked"] for ch in (email_entry, calls_entry, wa_entry))
    has_knowledge = bool(health.get("automation_ready")) or (knowledge_ok is True)
    auto_configured = bool(any_channel_configured and (knowledge_ok is not False or bool(health.get("automation_ready"))))
    auto_authorized = bool(auto_configured and billing_eligible and channel_authorized and not admin_blocked)
    auto_verified = bool(health.get("automation_ready") or (auto_configured and channel_authorized))
    auto_available = bool(execution_available and not maint and not platform_paused and not admin_blocked)
    auto_operational = bool(
        auto_on
        and auto_configured
        and auto_verified
        and billing_eligible
        and auto_available
        and channel_dispatch_permitted
    )
    auto_common = {
        "linked": auto_on,
        "workspace_automation_enabled": auto_on,
        "configured": auto_configured,
        "authorized": auto_authorized,
        "verified": auto_verified,
        "available": auto_available,
        "platform_execution_available": execution_available,
        "channel_authorized": channel_authorized,
        "channel_dispatch_permitted": channel_dispatch_permitted,
        "commercial_eligible": billing_eligible,
        "operational": auto_operational,
    }
    if maint:
        auto_entry = {
            **auto_common,
            "state": "paused", "badge": "Maintenance", "reason_category": "unavailable_infrastructure",
            "detail": "Platform is in maintenance mode or runtime config is unavailable; autonomous execution is paused.",
        }
    elif platform_paused:
        auto_entry = {
            **auto_common,
            "state": "paused", "badge": "Paused", "reason_category": "unavailable_infrastructure",
            "detail": "Platform control has paused autonomous execution across workspaces.",
        }
    elif admin_blocked:
        auto_entry = {
            **auto_common,
            "state": "disabled", "badge": "Suspended", "reason_category": "unavailable_infrastructure",
            "detail": "This workspace is suspended or retained; autonomous dispatch is disabled.",
        }
    elif not summary_ok:
        auto_entry = {
            **auto_common,
            "state": "unavailable", "badge": "Unavailable", "reason_category": "unavailable_infrastructure",
            "detail": "Commercial billing status could not be verified for autonomous execution.",
        }
    elif not billing_eligible:
        auto_entry = {
            **auto_common,
            "state": "action_required", "badge": "Billing required", "reason_category": "action_required",
            "detail": "Activate an active or complimentary subscription before autonomous engagement can run.",
        }
    elif not execution_available:
        auto_entry = {
            **auto_common,
            "state": "disabled" if execution.get("state") == "disabled" else "unavailable",
            "badge": "Execution disabled" if execution.get("state") == "disabled" else "Execution unavailable",
            "reason_category": "unavailable_infrastructure",
            "detail": f"Workspace automation is {'enabled' if auto_on else 'paused'}, while platform execution is currently {execution.get('badge', 'unavailable').lower()} ({execution.get('detail', '')}).",
        }
    elif not auto_on:
        auto_entry = {
            **auto_common,
            "state": "disabled", "badge": "Paused",
            "reason_category": "ready" if channel_authorized else "action_required",
            "detail": "Setup checked; workspace autonomous engagement is currently paused.",
        }
    elif not health.get("automation_ready") and not (has_knowledge and email_verified):
        auto_entry = {
            **auto_common,
            "state": "action_required", "badge": "Action required", "reason_category": "action_required",
            "detail": "Complete business knowledge and verify a communication channel before autonomous execution can run.",
        }
    elif not channel_dispatch_permitted:
        auto_entry = {
            **auto_common,
            "state": "paused", "badge": "Paused", "reason_category": "pending_approval",
            "detail": "Workspace automation is enabled and platform execution is ready, while outbound channel dispatch controls are not yet active.",
        }
    else:
        auto_entry = {
            **auto_common,
            "state": "operational", "badge": "Operational", "reason_category": "ready",
            "detail": "Autonomous engagement is operational within your spending limits and calling hours.",
        }

    return {
        "execution": execution,
        "integrations": {
            "automation": auto_entry,
            "email": email_entry,
            "website": web_entry,
            "calls": calls_entry,
            "whatsapp": wa_entry,
            "notifications": push_entry,
            "billing": billing_entry,
        },
        "onboarding": {
            "website_connected": bool(web_entry["linked"]),
            "channel_connected": bool(email_entry["linked"] or calls_entry["operational"] or wa_entry["linked"]),
        },
    }


@router.get("/workspaces/{business}/readiness")
async def workspace_readiness(business: UUID, authorization: Auth = None):
    """Single authoritative sanitized operational health + per-workspace integration readiness endpoint."""
    if __package__:
        from . import cron_worker
    else:
        import cron_worker

    m = gmail.core()
    uid = await m.user_id(authorization)
    b = str(business)
    feed = await _safe_rpc(m, "notification_feed", {"p_user": uid, "p_business": b})
    if not isinstance(feed, dict) or feed.get("result") != "ok":
        raise HTTPException(403, "Workspace access required")

    is_owner = isinstance(feed.get("health"), dict)
    health = dict(feed.get("health")) if is_owner else {}
    health.pop("worker", None)
    cfg = await effective_config(strict=True)
    config_available = bool(cfg.get("config_available", True))
    maint = bool(cfg.get("maintenance_mode")) or (not config_available)
    sched_enabled = cron_worker.scheduled_enabled()
    platform_paused_flag = await _platform_control_paused(m)
    platform_paused = bool(platform_paused_flag) if platform_paused_flag is not None else False

    if not is_owner:
        snap = await _safe_rpc(m, "rc7_cron_monitoring_snapshot", {})
        if isinstance(snap, dict) and isinstance(snap.get("scheduler"), dict) and snap["scheduler"].get("scheduler_enabled") is False:
            platform_paused = platform_paused or bool(snap["scheduler"].get("paused"))
        if sched_enabled:
            execution = _classify_scheduled_execution(
                snap,
                maintenance_mode=maint,
                platform_paused=platform_paused,
                config_available=config_available,
                pending_jobs=None,
            )
        else:
            worker_snap = snap.get("worker") if isinstance(snap, dict) else None
            execution = _classify_worker_execution(
                None,
                worker_snap=worker_snap if isinstance(worker_snap, dict) else None,
                maintenance_mode=maint,
                platform_paused=platform_paused,
                config_available=config_available,
                pending_jobs=None,
            )
        return gmail.no_cache({
            "result": "ok",
            "owner": False,
            "maintenance_mode": maint,
            "execution": execution,
            "integrations": {},
            "onboarding": None,
        })

    mailbox_task = _safe_rpc(m, "gmail_manage", {"p_user": uid, "p_business": b, "p_action": "status"})
    monitor_task = _safe_rpc(m, "email_monitor_status", {"p_user": uid, "p_business": b})
    web_hook_task = _safe_rpc(m, "website_manage", {"p_user": uid, "p_business": b, "p_action": "status"})
    web_pub_task = _safe_rpc(m, "public_site_manage", {"p_user": uid, "p_business": b, "p_action": "status", "p_config": {}})
    wa_task = _safe_rpc(m, "rc7_whatsapp_status", {"p_user": uid, "p_business": b})
    summary_task = _safe_rpc(m, "commercial_summary", {"p_user": uid, "p_business": b})
    verify_task = _safe_rpc(m, "customer_case_list", {"p_user": uid, "p_business": b, "p_kind": "verification"})
    cron_task = _safe_rpc(m, "rc7_cron_monitoring_snapshot", {}) if sched_enabled else asyncio.sleep(0, result=None)
    pending_task = _tenant_pending_jobs(m, b)
    biz_task = _workspace_business_record(m, b)
    knowledge_task = _workspace_knowledge_present(m, b)
    push_task = _tenant_push_state(m, b)

    (
        mailbox, mon, web_hook, web_pub, wa, summary, verify_data, cron_snap,
        tenant_pending, biz_rec, knowledge_ok, push_state,
    ) = await asyncio.gather(
        mailbox_task, monitor_task, web_hook_task, web_pub_task, wa_task, summary_task, verify_task, cron_task,
        pending_task, biz_task, knowledge_task, push_task,
    )

    wa_pid = str(wa.get("phone_number_id") or "").strip() if isinstance(wa, dict) else ""
    wa_auth_task = whatsapp_service.authorize_tenant_phone(m, b, wa_pid) if wa_pid else asyncio.sleep(0, result=None)
    wa_tmpl_task = _tenant_wa_template_evidence(m, b, wa if isinstance(wa, dict) else None)
    wa_auth, wa_templates = await asyncio.gather(wa_auth_task, wa_tmpl_task)

    if sched_enabled:
        execution = _classify_scheduled_execution(
            cron_snap,
            maintenance_mode=maint,
            platform_paused=platform_paused,
            config_available=config_available,
            pending_jobs=tenant_pending,
        )
    else:
        raw_health_for_exec = feed.get("health") if isinstance(feed.get("health"), dict) else None
        execution = _classify_worker_execution(
            raw_health_for_exec,
            maintenance_mode=maint,
            platform_paused=platform_paused,
            config_available=config_available,
            pending_jobs=tenant_pending,
        )

    providers = provider_readiness(
        workspace_wa=wa if isinstance(wa, dict) else None,
        wa_auth=wa_auth,
        db_verified=config_available,
    )
    computed = _compute_workspace_readiness(
        cfg=cfg,
        execution=execution,
        providers=providers,
        health=health,
        mailbox=mailbox,
        mon=mon,
        web_hook=web_hook,
        web_pub=web_pub,
        wa=wa,
        wa_auth=wa_auth,
        wa_templates=wa_templates,
        summary=summary,
        verify_data=verify_data,
        push_state=push_state,
        platform_paused=platform_paused,
        biz_rec=biz_rec,
        knowledge_ok=knowledge_ok,
    )
    return gmail.no_cache({
        "result": "ok",
        "owner": True,
        "maintenance_mode": maint,
        **computed,
    })


# --- Configurable Call-First Follow-Up Rules, Customer Preferences & Jobs ---

class FollowupStage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    delay_minutes: Annotated[int, Field(strict=True, ge=1, le=43200)]
    channel: Literal["call", "whatsapp", "email"]
    condition: Literal["no_response", "call_unanswered", "callback_requested", "info_requested", "open_enquiry"] = "no_response"


class FollowupRulesInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    first_contact_channel: Literal["call", "whatsapp", "email"] = "call"
    initial_delay_minutes: Annotated[int, Field(strict=True, ge=0, le=10080)] = 5
    stages: list[FollowupStage] = Field(max_length=10)
    max_attempts: Annotated[int, Field(strict=True, ge=1, le=10)] = 3
    min_spacing_minutes: Annotated[int, Field(strict=True, ge=15, le=10080)] = 60
    calling_fallback: Literal["whatsapp", "email", "none"] = "whatsapp"


class FollowupJobAction(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    action: Literal["create", "cancel", "reschedule"]
    lead_id: UUID | None = None
    job_id: UUID | None = None
    channel: Literal["call", "whatsapp", "email"] | None = None
    scheduled_at: datetime | None = None
    note: str = Field(default="", max_length=200)


class CustomerPreferencesInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    preferred_channel: Literal["call", "whatsapp", "email"] | None = None
    calls_allowed: StrictBool = True
    whatsapp_allowed: StrictBool = True
    email_allowed: StrictBool = True
    quiet_start_hour: Annotated[int, Field(strict=True, ge=0, le=23)] | None = None
    quiet_end_hour: Annotated[int, Field(strict=True, ge=0, le=23)] | None = None
    custom_min_spacing_minutes: Annotated[int, Field(strict=True, ge=15, le=10080)] | None = None
    callback_requested_at: datetime | None = None
    callback_channel: Literal["call", "whatsapp", "email"] | None = None
    info_requested: StrictBool | None = None


@router.get("/workspaces/{business}/rc7/followups")
async def get_followups(business: UUID, authorization: Auth = None):
    m = gmail.core()
    uid = await m.user_id(authorization)
    res = await m.rpc("rc7_get_followup_rules", {"p_user": uid, "p_business": str(business)})
    if not isinstance(res, dict) or res.get("result") != "ok":
        raise HTTPException(403, "Owner access required")
    return gmail.no_cache(res)


@router.put("/workspaces/{business}/rc7/followups")
async def save_followups(business: UUID, body: FollowupRulesInput, authorization: Auth = None):
    m = gmail.core()
    uid = await m.user_id(authorization)
    res = await m.rpc("rc7_save_followup_rules", {
        "p_user": uid,
        "p_business": str(business),
        "p_first_channel": body.first_contact_channel,
        "p_initial_delay": body.initial_delay_minutes,
        "p_stages": [s.model_dump(mode="json") for s in body.stages],
        "p_max_attempts": body.max_attempts,
        "p_min_spacing": body.min_spacing_minutes,
        "p_fallback": body.calling_fallback,
    })
    if not isinstance(res, dict) or res.get("result") != "ok":
        raise HTTPException(403 if res and res.get("result") == "forbidden" else 422, "Unable to save follow-up rules")
    return gmail.no_cache(res)


@router.post("/workspaces/{business}/rc7/followup-jobs")
async def manage_followup_job(business: UUID, body: FollowupJobAction, authorization: Auth = None):
    m = gmail.core()
    uid = await m.user_id(authorization)
    if body.action in ("create", "reschedule"):
        cfg = await effective_config(strict=True)
        if cfg.get("maintenance_mode"):
            raise HTTPException(503, "Platform is in maintenance mode; scheduling follow-ups is paused")
    res = await m.rpc("rc7_manage_followup_job", {
        "p_user": uid,
        "p_business": str(business),
        "p_action": body.action,
        "p_lead": str(body.lead_id) if body.lead_id else None,
        "p_job": str(body.job_id) if body.job_id else None,
        "p_channel": body.channel,
        "p_scheduled_at": body.scheduled_at.isoformat() if body.scheduled_at else None,
        "p_note": body.note,
    })
    if not isinstance(res, dict) or res.get("result") != "ok":
        raise HTTPException(403 if res and res.get("result") == "forbidden" else 422, "Follow-up job request rejected")
    return gmail.no_cache(res)


@router.get("/workspaces/{business}/leads/{lead}/preferences")
async def get_customer_preferences(business: UUID, lead: UUID, authorization: Auth = None):
    m = gmail.core()
    uid = await m.user_id(authorization)
    res = await m.rpc("rc7_get_customer_preferences", {"p_user": uid, "p_business": str(business), "p_lead": str(lead)})
    if not isinstance(res, dict) or res.get("result") != "ok":
        raise HTTPException(403 if res and res.get("result") == "forbidden" else 404, "Customer preferences unavailable")
    return gmail.no_cache(res)


@router.put("/workspaces/{business}/leads/{lead}/preferences")
async def save_customer_preferences(business: UUID, lead: UUID, body: CustomerPreferencesInput, authorization: Auth = None):
    m = gmail.core()
    uid = await m.user_id(authorization)
    res = await m.rpc("rc7_set_customer_preferences", {
        "p_user": uid,
        "p_business": str(business),
        "p_lead": str(lead),
        "p_pref_channel": body.preferred_channel,
        "p_calls": body.calls_allowed,
        "p_whatsapp": body.whatsapp_allowed,
        "p_email": body.email_allowed,
        "p_quiet_start": body.quiet_start_hour,
        "p_quiet_end": body.quiet_end_hour,
        "p_min_spacing": body.custom_min_spacing_minutes,
        "p_callback_at": body.callback_requested_at.isoformat() if body.callback_requested_at else None,
        "p_callback_channel": body.callback_channel,
        "p_info_requested": body.info_requested,
    })
    if not isinstance(res, dict) or res.get("result") != "ok":
        raise HTTPException(403 if res and res.get("result") == "forbidden" else 422, "Invalid customer preferences")
    return gmail.no_cache(res)


# --- Multi-Tenant WhatsApp Cloud Lifecycle & Authoritative Send ---

class WhatsAppConnect(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    action: Literal["connect", "disconnect"]
    phone_number_id: str = Field(default="", max_length=64)
    display_number: str = Field(default="", max_length=32)
    waba_id: str = Field(default="", max_length=64)


class WhatsAppTemplateRegister(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=128)
    language: str = Field(default="en", min_length=2, max_length=16)
    purpose: Literal["service", "utility", "marketing"] = "service"


class WhatsAppProvisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    business_id: UUID
    phone_number_id: str = Field(min_length=3, max_length=64)
    waba_id: str = Field(min_length=3, max_length=64)
    display_number: str = Field(min_length=7, max_length=32)
    active: StrictBool = True
    reason: str = Field(min_length=5, max_length=300)


class WhatsAppTemplateProvisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    business_id: UUID
    name: str = Field(min_length=1, max_length=128)
    language: str = Field(default="en", min_length=2, max_length=16)
    purpose: Literal["service", "utility", "marketing"] = "service"
    approved: StrictBool = True
    meta_template_id: str | None = Field(default=None, max_length=128)
    meta_status: str = Field(default="APPROVED", max_length=32)
    reason: str = Field(min_length=5, max_length=300)


class WhatsAppConsentInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    consented: StrictBool
    source: str = Field(min_length=3, max_length=120)


class WhatsAppSend(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    lead_id: UUID
    phone: str = Field(min_length=7, max_length=20, pattern=r"^\+?[0-9]{7,16}$")
    message: str = Field(default="", max_length=2000)
    purpose: Literal["service", "callback", "follow_up"] = "service"
    template_name: str | None = Field(default=None, max_length=128)
    template_language: str = Field(default="en", max_length=16)
    idempotency_key: str | None = Field(default=None, max_length=128)


async def _whatsapp_provider_token(business_id: str, phone_number_id: str) -> str | None:
    return await whatsapp_service.provider_token(gmail.core(), business_id, phone_number_id)


@router.post("/admin/api/whatsapp/provision")
async def admin_provision_whatsapp(body: WhatsAppProvisionRequest, authorization: Auth = None):
    actor = await admin.actor(authorization)
    m = gmail.core()
    res = await m.rpc("rc7_admin_provision_whatsapp", {
        "p_actor": actor,
        "p_business": str(body.business_id),
        "p_phone_number_id": body.phone_number_id,
        "p_waba_id": body.waba_id,
        "p_display_number": body.display_number,
        "p_active": body.active,
        "p_reason": body.reason,
    })
    if not isinstance(res, dict) or res.get("result") != "ok":
        st = res.get("result") if isinstance(res, dict) else "invalid"
        if st == "forbidden":
            raise HTTPException(403, "Active platform admin required")
        if st == "conflict":
            raise HTTPException(409, "Phone Number ID is bound to another workspace")
        raise HTTPException(422, "Invalid WhatsApp provisioning payload")
    return gmail.no_cache(res)


@router.post("/admin/api/whatsapp/templates/provision")
async def admin_provision_whatsapp_template(body: WhatsAppTemplateProvisionRequest, authorization: Auth = None):
    actor = await admin.actor(authorization)
    m = gmail.core()
    res = await m.rpc("rc7_whatsapp_register_template", {
        "p_user": actor,
        "p_business": str(body.business_id),
        "p_name": body.name,
        "p_language": body.language,
        "p_purpose": body.purpose,
        "p_approved": body.approved,
        "p_meta_id": body.meta_template_id,
        "p_approval_source": "admin_provisioned",
        "p_meta_status": body.meta_status,
        "p_actor": actor,
    })
    if not isinstance(res, dict) or res.get("result") != "ok":
        st = res.get("result") if isinstance(res, dict) else "invalid"
        raise HTTPException(403 if st == "forbidden" else 422, "Template provisioning rejected")
    return gmail.no_cache(res)


async def _whatsapp_route_payload(
    m,
    business_id: str,
    res: dict[str, Any],
    *,
    wa_auth: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if __package__:
        from . import cron_worker
    else:
        import cron_worker

    cfg = await effective_config(strict=True)
    config_available = bool(cfg.get("config_available", True))
    maint = bool(cfg.get("maintenance_mode")) or (not config_available)
    paused_flag, biz_rec, wa_templates = await asyncio.gather(
        _platform_control_paused(m),
        _workspace_business_record(m, business_id),
        _tenant_wa_template_evidence(m, business_id, res),
    )
    platform_paused = bool(paused_flag) if paused_flag is not None else False
    admin_blocked = bool(biz_rec and (biz_rec.get("admin_suspended") or biz_rec.get("retained_workspace")))
    auto_on = bool(biz_rec.get("automation_on")) if (isinstance(biz_rec, dict) and "automation_on" in biz_rec) else None
    billing_eligible = bool(isinstance(biz_rec, dict) and (not admin_blocked)) if biz_rec is not None else True
    execution_available = (not maint) and (not platform_paused) and (
        cron_worker.scheduled_enabled() or bool(os.getenv("ENABLE_RC7_FOLLOWUP_WORKER", "").lower() == "true")
    )
    readiness = _evaluate_whatsapp_readiness(
        wa=res,
        wa_auth=wa_auth,
        wa_templates=wa_templates,
        execution_available=execution_available,
        maint=maint,
        config_available=config_available,
        platform_paused=platform_paused,
        admin_blocked=admin_blocked,
        billing_eligible=billing_eligible,
        auto_on=auto_on,
    )
    return gmail.no_cache({
        **res,
        "platform_readiness": provider_readiness(workspace_wa=res, wa_auth=wa_auth, db_verified=config_available)["whatsapp"],
        "readiness": readiness,
    })


@router.get("/workspaces/{business}/whatsapp")
async def get_whatsapp(business: UUID, authorization: Auth = None):
    m = gmail.core()
    uid = await m.user_id(authorization)
    b = str(business)
    res = await m.rpc("rc7_whatsapp_status", {"p_user": uid, "p_business": b})
    if not isinstance(res, dict) or res.get("result") != "ok":
        raise HTTPException(403, "Owner access required")
    wa_pid = str(res.get("phone_number_id") or "").strip()
    wa_auth = await whatsapp_service.authorize_tenant_phone(m, b, wa_pid) if wa_pid else None
    return await _whatsapp_route_payload(m, b, res, wa_auth=wa_auth)


@router.post("/workspaces/{business}/whatsapp")
async def configure_whatsapp(business: UUID, body: WhatsAppConnect, authorization: Auth = None):
    m = gmail.core()
    uid = await m.user_id(authorization)
    b = str(business)
    wa_auth: dict[str, Any] | None = None
    if body.action == "connect":
        # Verify workspace authorization/ownership BEFORE writing phone_number_id (prevents squatting/claiming another tenant's number).
        st = await m.rpc("rc7_whatsapp_status", {"p_user": uid, "p_business": b})
        if not isinstance(st, dict) or st.get("result") != "ok":
            raise HTTPException(403, "Owner access required")
        tok, claimed_by_other = whatsapp_service.tenant_map_token(b, body.phone_number_id)
        if claimed_by_other:
            raise HTTPException(409, "Phone Number ID is already bound to another workspace")
        binding = await m.rpc("rc7_whatsapp_check_binding", {"p_business": b, "p_phone_number_id": body.phone_number_id})
        if isinstance(binding, dict) and binding.get("claimed_by_other"):
            raise HTTPException(409, "Phone Number ID is already bound to another workspace")
        provisioned_ok = isinstance(binding, dict) and binding.get("provisioned") is True and bool(os.getenv("WHATSAPP_ACCESS_TOKEN", "").strip())
        if not tok and not provisioned_ok:
            raise HTTPException(403, "WhatsApp number must have a tenant-scoped token or active administrative provisioning before connecting")
        wa_auth = {
            "token_available": True,
            "claimed_by_other": False,
            "source": "tenant_map" if tok else "admin_provisioned",
            "phone_number_id": str(body.phone_number_id or "").strip() or None,
        }

    res = await m.rpc("rc7_whatsapp_configure", {
        "p_user": uid,
        "p_business": b,
        "p_action": body.action,
        "p_phone_number_id": body.phone_number_id,
        "p_display_number": body.display_number,
        "p_waba_id": body.waba_id,
    })
    if not isinstance(res, dict) or res.get("result") != "ok":
        rstate = res.get("result") if isinstance(res, dict) else "invalid"
        if rstate == "forbidden":
            raise HTTPException(403, "Owner access required")
        if rstate == "conflict":
            raise HTTPException(409, "Phone Number ID is already bound to another workspace")
        raise HTTPException(422, "Invalid WhatsApp configuration")
    return await _whatsapp_route_payload(m, b, res, wa_auth=wa_auth)


@router.post("/workspaces/{business}/whatsapp/verify")
async def verify_whatsapp(business: UUID, authorization: Auth = None):
    m = gmail.core()
    uid = await m.user_id(authorization)
    b = str(business)
    res = await whatsapp_service.verify_connection(m, uid, b)
    wa_auth = (
        {"token_available": res.get("status") == "connected", "claimed_by_other": False, "source": "verified"}
        if isinstance(res, dict) and res.get("phone_number_id")
        else None
    )
    return await _whatsapp_route_payload(m, b, res, wa_auth=wa_auth)


@router.post("/workspaces/{business}/whatsapp/templates")
async def register_whatsapp_template(business: UUID, body: WhatsAppTemplateRegister, authorization: Auth = None):
    m = gmail.core()
    uid = await m.user_id(authorization)
    res = await whatsapp_service.sync_template(
        m,
        uid=uid,
        business=str(business),
        name=body.name,
        language=body.language,
        purpose=body.purpose,
    )
    return gmail.no_cache(res)


@router.post("/workspaces/{business}/whatsapp/leads/{lead}/consent")
async def record_whatsapp_consent(business: UUID, lead: UUID, body: WhatsAppConsentInput, authorization: Auth = None):
    m = gmail.core()
    uid = await m.user_id(authorization)
    res = await m.rpc("rc7_record_whatsapp_consent", {
        "p_user": uid,
        "p_business": str(business),
        "p_lead": str(lead),
        "p_consented": body.consented,
        "p_source": body.source,
    })
    if not isinstance(res, dict) or res.get("result") != "ok":
        st = res.get("result") if isinstance(res, dict) else "invalid"
        raise HTTPException(403 if st == "forbidden" else 404 if st == "missing" else 422, "Unable to update WhatsApp consent")
    return gmail.no_cache(res)


@router.get("/workspaces/{business}/whatsapp/messages")
async def whatsapp_messages(business: UUID, lead_id: UUID | None = None, authorization: Auth = None):
    m = gmail.core()
    uid = await m.user_id(authorization)
    res = await m.rpc("rc7_whatsapp_history", {
        "p_user": uid, "p_business": str(business), "p_lead": str(lead_id) if lead_id else None,
    })
    if not isinstance(res, dict) or res.get("result") != "ok":
        raise HTTPException(403, "Owner access required")
    return gmail.no_cache(res)


@router.post("/workspaces/{business}/whatsapp/send")
async def send_whatsapp_message(
    business: UUID,
    body: WhatsAppSend,
    authorization: Auth = None,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
):
    m = gmail.core()
    uid = await m.user_id(authorization)
    idem = (idempotency_key or body.idempotency_key or "").strip()
    if not idem:
        # Derive deterministic key per lead + content payload hash (never time.time()).
        digest = hashlib.sha256(f"{business}:{body.lead_id}:{body.phone}:{body.template_name or ''}:{body.message}".encode()).hexdigest()[:32]
        idem = f"manual:{digest}"

    out = await whatsapp_service.dispatch(
        m,
        uid=uid,
        business=str(business),
        lead_id=str(body.lead_id),
        phone=body.phone,
        purpose=body.purpose,
        message=body.message,
        template_name=body.template_name,
        template_language=body.template_language,
        idempotency_key=idem,
    )
    if out["outcome"] == "failed":
        raise HTTPException(422, out.get("error") or "WhatsApp rejected message")
    if out["outcome"] == "uncertain":
        raise HTTPException(502, "WhatsApp delivery outcome uncertain; held for reconciliation before retrying")
    return gmail.no_cache({
        "result": "ok",
        "provider_message_id": out["provider_message_id"],
        "mode": out["mode"],
        "usage_source_id": out["usage_source_id"],
        "record": out["record"],
    })


@router.get("/whatsapp/webhook")
async def whatsapp_webhook_challenge(request: Request):
    mode = request.query_params.get("hub.mode", "")
    token = request.query_params.get("hub.verify_token", "")
    value = request.query_params.get("hub.challenge", "")
    expected = os.getenv("WHATSAPP_WEBHOOK_VERIFY_TOKEN", "")
    out = wa_proto.challenge(mode, token, value, expected)
    if out is None:
        raise HTTPException(403, "Invalid webhook challenge")
    return PlainTextResponse(out)


@router.post("/whatsapp/webhook")
async def whatsapp_webhook_ingest(request: Request, x_hub_signature_256: Annotated[str | None, Header()] = None):
    secret = os.getenv("WHATSAPP_APP_SECRET", "").encode()
    if not secret:
        raise HTTPException(503, "WhatsApp webhook secret not configured")
    raw = await request.body()
    try:
        events = wa_proto.parse(raw, x_hub_signature_256 or "", secret)
    except wa_proto.InvalidWebhook as exc:
        raise HTTPException(403, str(exc)) from None

    m = gmail.core()
    accepted = 0
    quarantined = 0
    rejected = 0
    for ev in events:
        event_ts = datetime.fromtimestamp(ev.timestamp, tz=timezone.utc).isoformat()
        res = await m.rpc("rc7_whatsapp_ingest", {
            "p_phone_number_id": ev.phone_id,
            "p_waba_id": ev.waba,
            "p_customer_phone": ev.customer,
            "p_provider_mid": ev.message_id,
            "p_kind": ev.kind,
            "p_body": ev.text,
            "p_status": ev.status,
            "p_optout": ev.optout_candidate,
            "p_event_ts": event_ts,
            "p_contact_name": ev.contact_name,
        })
        if isinstance(res, dict) and res.get("result") in ("ok", "duplicate_ignored"):
            accepted += 1
        elif isinstance(res, dict) and res.get("result") == "quarantined":
            quarantined += 1
        elif isinstance(res, dict) and res.get("result") == "invalid_timestamp":
            rejected += 1
    return gmail.no_cache({"result": "ok", "accepted": accepted, "quarantined": quarantined, "rejected": rejected, "total": len(events)})


# --- Hardened Sagi Assistant with Real Lead Digest & Verified Execution Receipts ---

class AssistantQuery(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    prompt: str = Field(min_length=1, max_length=1000)
    lead_id: UUID | None = None
    confirmation_token: str | None = Field(default=None, pattern=r"^[0-9a-f]{48}$")


async def _extract_assistant_intent(prompt: str) -> dict[str, Any]:
    q = prompt.strip().lower()
    clean_words = re.sub(r"[^a-z0-9\s]", " ", q).split()
    greeting_tokens = {"hi", "hello", "hey", "helo", "hii", "hiii", "namaste", "yo", "hola", "morning", "afternoon", "evening", "thanks", "thank", "ok", "okay"}
    if clean_words and len(clean_words) <= 4 and all(w in greeting_tokens or w in ("sagi", "there", "please", "team") for w in clean_words) and any(w in greeting_tokens for w in clean_words):
        return {"intent": "greeting", "delay_minutes": None, "channel": None}
    if re.fullmatch(r"(how are you|how r u|how's it going|what's up|whats up|sup)\??", q):
        return {"intent": "greeting", "delay_minutes": None, "channel": None}
    if q in ("help", "help me", "menu", "options", "commands") or "what can you do" in q:
        return {"intent": "help", "delay_minutes": None, "channel": None}

    if _valid_ai_config():
        url = os.getenv("AI_CHAT_COMPLETIONS_URL", "").strip()
        key = os.getenv("AI_API_KEY", "").strip() or os.getenv("OPENAI_API_KEY", "").strip()
        model = str(cached_value("ai_model", "gpt-4.1-mini"))
        sys_msg = (
            'Classify the user business request into JSON {"intent":"greeting|help|channel_status|spending|whatsapp|subscription|'
            'pause_automation|resume_automation|schedule_callback|pending_followups|summarise_enquiries|diagnostics|general",'
            '"delay_minutes":integer_or_null,"channel":"call|whatsapp|email|null"}. '
            'Only choose "diagnostics" if the user explicitly asks to diagnose, troubleshoot, debug, or inspect technical integration health. '
            'JSON only.'
        )
        try:
            async with httpx.AsyncClient(timeout=8, follow_redirects=False) as client:
                r = await client.post(
                    url,
                    headers={"Authorization": f"Bearer {key}"},
                    json={"model": model, "messages": [{"role": "system", "content": sys_msg}, {"role": "user", "content": prompt}], "temperature": 0, "max_tokens": 120},
                )
                r.raise_for_status()
                parsed = json.loads(r.json()["choices"][0]["message"]["content"])
                if isinstance(parsed, dict) and "intent" in parsed:
                    return parsed
        except Exception:
            pass

    if any(k in q for k in ("diagnostic", "diagnostics", "troubleshoot", "debug", "integration health", "why not working", "connection error", "system health")):
        return {"intent": "diagnostics", "delay_minutes": None, "channel": None}
    if any(k in q for k in ("spend", "budget", "usage", "cost", "spent")):
        return {"intent": "spending", "delay_minutes": None, "channel": None}
    if "whatsapp" in q and not any(k in q for k in ("callback", "schedule", "follow up", "follow-up")):
        return {"intent": "whatsapp", "delay_minutes": None, "channel": None}
    if any(k in q for k in ("subscription", "billing", "plan", "invoice", "750")):
        return {"intent": "subscription", "delay_minutes": None, "channel": None}
    if any(k in q for k in ("callback", "follow up", "follow-up", "schedule")):
        m = re.search(r"(\d+)\s*(min|minute|hour|hr|day)", q)
        mins = 60
        if m:
            n = int(m.group(1))
            mins = n * (1440 if m.group(2).startswith("day") else 60 if m.group(2).startswith(("hour", "hr")) else 1)
        elif "tomorrow" in q:
            mins = 1440
        ch = "whatsapp" if "whatsapp" in q else ("email" if "email" in q else "call")
        return {"intent": "schedule_callback" if any(k in q for k in ("callback", "schedule", "call ")) else "pending_followups", "delay_minutes": mins, "channel": ch}
    if "pause" in q and ("automation" in q or "sagi" in q):
        return {"intent": "pause_automation", "delay_minutes": None, "channel": None}
    if "resume" in q or ("enable" in q and "automation" in q) or "activate automation" in q:
        return {"intent": "resume_automation", "delay_minutes": None, "channel": None}
    if any(k in q for k in ("enquiry", "enquiries", "attention", "lead", "customer", "summarise", "summarize", "summary")):
        return {"intent": "summarise_enquiries", "delay_minutes": None, "channel": None}
    if any(k in q for k in ("email", "gmail", "outlook", "website", "call", "voice", "channel", "status", "connected", "ready")):
        return {"intent": "channel_status", "delay_minutes": None, "channel": None}
    return {"intent": "general", "delay_minutes": None, "channel": None}


async def _execute_bound_action(m, uid: str, business: UUID, action_name: str, params: dict[str, Any]) -> tuple[str, str, list[dict[str, str]]]:
    if action_name == "pause_automation":
        res = await m.rpc("automation_manage", {"p_user": uid, "p_business": str(business), "p_action": "pause"})
        ok = isinstance(res, dict) and res.get("result") == "ok" and res.get("enabled") is False
        return (
            "Workspace automation is now paused. In-flight provider submissions will reconcile safely.",
            "completed" if ok else "failed",
            [{"label": "Open Automation", "target": "Automation"}],
        )

    cfg = await effective_config(strict=True)
    paused_flag = await _platform_control_paused(m)
    if cfg.get("maintenance_mode") or not cfg.get("config_available", True) or paused_flag is True:
        return (
            "Platform is in maintenance or pause mode; new autonomous actions and scheduled outreach are blocked.",
            "failed",
            [{"label": "Open Automation", "target": "Automation"}],
        )

    if action_name == "resume_automation":
        res = await m.rpc("automation_manage", {"p_user": uid, "p_business": str(business), "p_action": "enable", "p_hours": 24})
        ok = isinstance(res, dict) and res.get("ready") is True
        return (
            "Workspace automation is now active." if ok else "Cannot activate yet: complete business knowledge and verify at least one channel.",
            "completed" if ok else "failed",
            [{"label": "Open Automation", "target": "Automation"}],
        )

    if action_name == "schedule_callback":
        lead_id = params.get("lead_id")
        delay = max(1, min(43200, int(params.get("delay_minutes") or 60)))
        channel = str(params.get("channel") or "call")
        if channel not in ("call", "whatsapp", "email"):
            return ("Unsupported callback channel.", "failed", [])
        if not lead_id:
            return ("Select a customer first to schedule a callback.", "failed", [{"label": "Open Customers", "target": "Customers"}])

        # Verify customer ownership & preferences before queueing.
        prefs = await m.rpc("rc7_get_customer_preferences", {"p_user": uid, "p_business": str(business), "p_lead": str(lead_id)})
        if not isinstance(prefs, dict) or prefs.get("result") != "ok":
            return ("Customer does not belong to this workspace or is unavailable.", "failed", [{"label": "Open Customers", "target": "Customers"}])
        if (channel == "call" and not prefs.get("calls_allowed", True)) or (channel == "whatsapp" and not prefs.get("whatsapp_allowed", True)) or (channel == "email" and not prefs.get("email_allowed", True)):
            return (f"Customer preferences block {channel} contact.", "failed", [{"label": "View Customers", "target": "Customers"}])

        when = (datetime.now(timezone.utc) + timedelta(minutes=delay)).isoformat()
        res = await m.rpc("rc7_manage_followup_job", {
            "p_user": uid, "p_business": str(business), "p_action": "create",
            "p_lead": str(lead_id), "p_job": None, "p_channel": channel,
            "p_scheduled_at": when, "p_note": "Scheduled via Sagi Assistant",
        })
        if isinstance(res, dict) and res.get("result") == "ok" and res.get("job_id"):
            return (
                f"Queued {channel} follow-up for customer (job {res['job_id']}, due in {delay} min). Worker execution remains subject to spending limits, opt-out checks, and working hours.",
                "completed",
                [{"label": "View Follow-ups", "target": "Activity"}],
            )
        return ("Could not schedule follow-up; customer may be closed, paused, or opted out.", "failed", [{"label": "View Customers", "target": "Customers"}])

    return ("Unsupported confirmed action.", "failed", [])


async def _assistant_workspace_readiness(
    m,
    uid: str,
    b: str,
    *,
    feed: dict[str, Any] | None,
    summary: dict[str, Any] | None,
    wa: dict[str, Any] | None,
) -> dict[str, Any]:
    if __package__:
        from . import cron_worker
    else:
        import cron_worker

    cfg = await effective_config(strict=True)
    config_available = bool(cfg.get("config_available", True))
    maint = bool(cfg.get("maintenance_mode")) or (not config_available)
    sched_enabled = cron_worker.scheduled_enabled()
    paused_flag, biz_rec, knowledge_ok, push_state = await asyncio.gather(
        _platform_control_paused(m),
        _workspace_business_record(m, b),
        _workspace_knowledge_present(m, b),
        _tenant_push_state(m, b),
    )
    platform_paused = bool(paused_flag) if paused_flag is not None else False
    mailbox, mon, web_hook, web_pub, verify_data, cron_snap = await asyncio.gather(
        _safe_rpc(m, "gmail_manage", {"p_user": uid, "p_business": b, "p_action": "status"}),
        _safe_rpc(m, "email_monitor_status", {"p_user": uid, "p_business": b}),
        _safe_rpc(m, "website_manage", {"p_user": uid, "p_business": b, "p_action": "status"}),
        _safe_rpc(m, "public_site_manage", {"p_user": uid, "p_business": b, "p_action": "status", "p_config": {}}),
        _safe_rpc(m, "customer_case_list", {"p_user": uid, "p_business": b, "p_kind": "verification"}),
        _safe_rpc(m, "rc7_cron_monitoring_snapshot", {}) if sched_enabled else asyncio.sleep(0, result=None),
    )
    wa_pid = str(wa.get("phone_number_id") or "").strip() if isinstance(wa, dict) else ""
    wa_auth_task = whatsapp_service.authorize_tenant_phone(m, b, wa_pid) if wa_pid else asyncio.sleep(0, result=None)
    wa_tmpl_task = _tenant_wa_template_evidence(m, b, wa if isinstance(wa, dict) else None)
    wa_auth, wa_templates = await asyncio.gather(wa_auth_task, wa_tmpl_task)

    raw_health = dict(feed.get("health")) if isinstance(feed, dict) and isinstance(feed.get("health"), dict) else {}
    health = dict(raw_health)
    health.pop("worker", None)
    if sched_enabled:
        execution = _classify_scheduled_execution(
            cron_snap,
            maintenance_mode=maint,
            platform_paused=platform_paused,
            config_available=config_available,
            pending_jobs=None,
        )
    else:
        execution = _classify_worker_execution(
            raw_health,
            maintenance_mode=maint,
            platform_paused=platform_paused,
            config_available=config_available,
            pending_jobs=None,
        )
    providers = provider_readiness(
        workspace_wa=wa if isinstance(wa, dict) else None,
        wa_auth=wa_auth,
        db_verified=config_available,
    )
    return _compute_workspace_readiness(
        cfg=cfg,
        execution=execution,
        providers=providers,
        health=health,
        mailbox=mailbox,
        mon=mon,
        web_hook=web_hook,
        web_pub=web_pub,
        wa=wa,
        wa_auth=wa_auth,
        wa_templates=wa_templates,
        summary=summary,
        verify_data=verify_data,
        push_state=push_state,
        platform_paused=platform_paused,
        biz_rec=biz_rec,
        knowledge_ok=knowledge_ok,
    )


def _format_automation_phrase(auto_info: dict[str, Any]) -> str:
    if auto_info.get("operational"):
        return "active and operational"
    if auto_info.get("workspace_automation_enabled"):
        return f"active in workspace settings, currently {auto_info.get('badge', 'paused').lower()} ({auto_info.get('detail', '')})"
    return f"paused ({auto_info.get('detail', 'workspace automation is off')})"


@router.post("/workspaces/{business}/assistant")
async def assistant_operate(business: UUID, body: AssistantQuery, authorization: Auth = None):
    m = gmail.core()
    uid = await m.user_id(authorization)
    b = str(business)
    summary = await m.rpc("commercial_summary", {"p_user": uid, "p_business": b})
    if not isinstance(summary, dict) or summary.get("result") != "ok":
        raise HTTPException(403, "Owner access required")

    if body.confirmation_token:
        confirmed = await m.rpc("rc7_confirm_assistant_action", {
            "p_user": uid, "p_business": b, "p_token": body.confirmation_token,
        })
        if not isinstance(confirmed, dict) or confirmed.get("result") != "ok":
            raise HTTPException(409, "Confirmation token is invalid, expired, or already used")
        reply, status, actions = await _execute_bound_action(
            m, uid, business, confirmed["action_name"], confirmed.get("parameters") or {}
        )
        return gmail.no_cache({
            "result": "ok", "reply": reply, "action": confirmed["action_name"],
            "status": status, "receipt_id": confirmed.get("receipt_id"), "suggested_actions": actions,
        })

    parsed = await _extract_assistant_intent(body.prompt)
    intent = parsed.get("intent", "diagnostics")
    wa = await m.rpc("rc7_whatsapp_status", {"p_user": uid, "p_business": b})
    followups = await m.rpc("rc7_get_followup_rules", {"p_user": uid, "p_business": b})
    feed = await m.rpc("notification_feed", {"p_user": uid, "p_business": b})

    followups_ok = isinstance(followups, dict) and followups.get("result") == "ok" and isinstance(followups.get("upcoming_jobs"), list)
    upcoming = followups["upcoming_jobs"] if followups_ok else None
    events_ok = isinstance(feed, dict) and feed.get("result") == "ok" and isinstance(feed.get("events"), list)
    events = feed["events"] if events_ok else None

    if intent == "spending":
        finalized = (summary.get("monthly_finalized_paise") or 0) / 100
        pending = (summary.get("monthly_pending_paise") or 0) / 100
        limit = (summary.get("monthly_limit_paise") or 0) / 100
        remaining = max(0.0, limit - finalized - pending)
        reply = f"₹{finalized:.2f} finalized and ₹{pending:.2f} pending this month, with ₹{remaining:.2f} remaining under your ₹{limit:.2f} monthly limit."
        action_name, status, actions = "spending_today", "completed", [{"label": "Manage spending limits", "target": "Usage & spending limits"}]
    elif intent == "whatsapp":
        ws_ready = await _assistant_workspace_readiness(m, uid, b, feed=feed if isinstance(feed, dict) else None, summary=summary, wa=wa if isinstance(wa, dict) else None)
        wa_info = ws_ready["integrations"]["whatsapp"]
        reply = f"WhatsApp workspace status: {wa_info['badge']}. {wa_info['detail']}"
        action_name, status, actions = "check_whatsapp", "completed", [{"label": "Open WhatsApp settings", "target": "WhatsApp"}]
    elif intent == "subscription":
        sub = summary.get("status", "unknown")
        reply = f"Subscription is {sub}. Platform charge is ₹750.00/month plus metered usage."
        action_name, status, actions = "subscription_status", "completed", [{"label": "Open Subscription & billing", "target": "Subscription & billing"}]
    elif intent == "pending_followups":
        if upcoming is not None:
            reply = f"You have {len(upcoming)} scheduled follow-up job(s). First contact defaults to {followups.get('first_contact_channel', 'call')}."
        else:
            reply = "Scheduled follow-up statistics are temporarily unavailable right now."
        action_name, status, actions = "pending_followups", "completed", [{"label": "Open Follow-ups", "target": "Activity"}, {"label": "Edit rules", "target": "Automation"}]
    elif intent == "summarise_enquiries":
        digest = await m.rpc("rc7_lead_digest", {"p_user": uid, "p_business": b, "p_lead": str(body.lead_id) if body.lead_id else None})
        digest_ok = isinstance(digest, dict) and digest.get("result") == "ok"
        leads = digest.get("leads", []) if digest_ok and isinstance(digest.get("leads"), list) else []
        if leads:
            lines = [
                f"{x.get('name', 'Customer')} ({x.get('status', 'new')}): {x.get('subject', 'Enquiry')} — \"{(x.get('enquiry_excerpt') or '').strip()[:80]}\" [{x.get('active_followups', 0)} active follow-up(s)]"
                for x in leads[:4]
            ]
            open_cnt = digest.get("open_count") if isinstance(digest.get("open_count"), int) else len(leads)
            reply = f"{open_cnt} open enquiry(ies): " + " | ".join(lines)
        elif not digest_ok:
            reply = "Customer enquiry summary is temporarily unavailable right now."
        else:
            health = feed.get("health", {}) if isinstance(feed, dict) and isinstance(feed.get("health"), dict) else {}
            reply = f"No open customer enquiries recorded yet. Workspace automation setting is {'active' if health.get('automation_enabled') else 'paused'}."
        action_name, status, actions = "summarise_enquiries", "completed", [{"label": "View Customers", "target": "Customers"}, {"label": "View Activity", "target": "Activity"}]
    elif intent in ("pause_automation", "resume_automation", "schedule_callback"):
        params = {
            "lead_id": str(body.lead_id) if body.lead_id else None,
            "delay_minutes": parsed.get("delay_minutes") or 60,
            "channel": parsed.get("channel") or "call",
        }
        if intent == "schedule_callback" and not body.lead_id:
            reply = "Open a specific customer first so I can bind the scheduled callback to that customer."
            action_name, status, actions = "schedule_callback", "rejected", [{"label": "Open Customers", "target": "Customers"}]
        else:
            desc = (
                "Pause workspace automation" if intent == "pause_automation"
                else "Activate workspace automation" if intent == "resume_automation"
                else f"Queue {params['channel']} follow-up in {params['delay_minutes']} minutes"
            )
            rec = await m.rpc("rc7_record_assistant_action", {
                "p_user": uid, "p_business": b, "p_action": intent,
                "p_params": params, "p_status": "authorized", "p_detail": desc,
            })
            tok = rec.get("confirmation_token") if isinstance(rec, dict) else None
            return gmail.no_cache({
                "result": "ok",
                "reply": f"{desc}. Tap confirm below to execute with your workspace authorization.",
                "action": intent,
                "status": "authorized",
                "confirmation_token": tok,
                "receipt_id": rec.get("receipt_id") if isinstance(rec, dict) else None,
                "suggested_actions": [{"label": f"Confirm: {desc}", "target": f"token:{tok}"}] if tok else [],
            })
    elif intent == "greeting":
        ws_ready = await _assistant_workspace_readiness(m, uid, b, feed=feed if isinstance(feed, dict) else None, summary=summary, wa=wa if isinstance(wa, dict) else None)
        auto_phrase = _format_automation_phrase(ws_ready["integrations"]["automation"])
        sub = str(summary.get("status") or "unavailable").replace("_", " ")
        followup_txt = f"{len(upcoming)} scheduled follow-up(s)" if upcoming is not None else "follow-up count unavailable"
        event_txt = f"{len(events)} recent activity event(s)" if events is not None else "activity stream unavailable"
        reply = (
            f"Hi! Welcome back. Workspace automation is {auto_phrase}. Subscription is {sub}, "
            f"with {followup_txt} and {event_txt}. How can I help?"
        )
        action_name, status, actions = "greeting", "completed", [
            {"label": "View Customers", "target": "Customers"},
            {"label": "View Activity", "target": "Activity"},
            {"label": "Open Automation", "target": "Automation"},
        ]
    elif intent == "help":
        reply = (
            "I can summarise recent customer enquiries, inspect pending follow-ups, schedule a callback for an open lead, "
            "check monthly spending or subscription status, review channel setup, or pause and resume automation."
        )
        action_name, status, actions = "help", "completed", [
            {"label": "Summarise enquiries", "target": "Customers"},
            {"label": "Open Automation", "target": "Automation"},
            {"label": "Manage spending limits", "target": "Usage & spending limits"},
        ]
    elif intent == "channel_status":
        ws_ready = await _assistant_workspace_readiness(m, uid, b, feed=feed if isinstance(feed, dict) else None, summary=summary, wa=wa if isinstance(wa, dict) else None)
        ints = ws_ready["integrations"]
        reply = (
            f"Channel status — Automation: {ints['automation']['badge']}; "
            f"Email: {ints['email']['badge']}; Website: {ints['website']['badge']}; "
            f"Calls: {ints['calls']['badge']}; WhatsApp: {ints['whatsapp']['badge']}; "
            f"Notifications: {ints['notifications']['badge']}."
        )
        action_name, status, actions = "channel_status", "completed", [
            {"label": "Open Connected services", "target": "Connected services"},
            {"label": "Open Notifications", "target": "Notifications"},
        ]
    elif intent == "diagnostics":
        ws_ready = await _assistant_workspace_readiness(m, uid, b, feed=feed if isinstance(feed, dict) else None, summary=summary, wa=wa if isinstance(wa, dict) else None)
        ints = ws_ready["integrations"]
        notes = [f"Execution: {ws_ready['execution']['badge']}"]
        for key, label in (
            ("automation", "Automation"),
            ("email", "Email"),
            ("website", "Website"),
            ("calls", "Calls"),
            ("whatsapp", "WhatsApp"),
            ("notifications", "Notifications"),
        ):
            entry = ints[key]
            if not entry.get("operational"):
                notes.append(f"{label}: {entry['badge']} — {entry['detail']}")
        reply = "Workspace readiness check: " + ("; ".join(notes) + "." if len(notes) > 1 else f"{ws_ready['execution']['badge']}; all checked channels are operational.")
        action_name, status, actions = "diagnostics", "completed", [{"label": "Open Connected services", "target": "Connected services"}]
    else:
        ws_ready = await _assistant_workspace_readiness(m, uid, b, feed=feed if isinstance(feed, dict) else None, summary=summary, wa=wa if isinstance(wa, dict) else None)
        auto_phrase = _format_automation_phrase(ws_ready["integrations"]["automation"])
        followup_txt = f"{len(upcoming)} scheduled follow-up(s)" if upcoming is not None else "follow-up statistics currently unavailable"
        reply = (
            f"I didn't match a specific workspace command for \"{body.prompt[:80]}\", "
            f"but here is where things stand: workspace automation is {auto_phrase}, "
            f"with {followup_txt}. Try asking about recent enquiries, spending, billing, or follow-ups."
        )
        action_name, status, actions = "general_reply", "completed", [
            {"label": "View Customers", "target": "Customers"},
            {"label": "View Activity", "target": "Activity"},
        ]

    receipt = await m.rpc("rc7_record_assistant_action", {
        "p_user": uid, "p_business": b, "p_action": action_name,
        "p_params": {"lead_id": str(body.lead_id) if body.lead_id else None},
        "p_status": status, "p_detail": reply[:300],
    })
    return gmail.no_cache({
        "result": "ok", "reply": reply, "action": action_name, "status": status,
        "receipt_id": receipt.get("receipt_id") if isinstance(receipt, dict) else None, "suggested_actions": actions,
    })
