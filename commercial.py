"""Owner billing and MFA-gated commercial operations."""
from decimal import Decimal
from html import escape
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Header, Query
from fastapi.responses import HTMLResponse
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

if __package__:
    from . import admin, billing, gmail
else:
    import admin, billing, gmail

router = APIRouter()
Auth = Annotated[str | None, Header()]
Money = Annotated[int, Field(strict=True, ge=0, le=100_000_000_000)]


class Limits(BaseModel):
    model_config = ConfigDict(extra="forbid")
    daily_paise: Money
    monthly_paise: Money

    @model_validator(mode="after")
    def ordered(self):
        if self.daily_paise > self.monthly_paise:
            raise ValueError("Daily limit exceeds monthly limit")
        return self


class OperatorAction(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    reason: str = Field(min_length=5, max_length=300)
    action: Literal["expense", "complimentary", "cost_limit"]
    until: AwareDatetime | None = None
    reference: str | None = Field(default=None, min_length=1, max_length=150)
    amount_paise: Money | None = None
    kind: Literal["ai", "email", "call", "verification_email", "sms", "marketing_email", "whatsapp", "media_upload", "media_download"] | None = None
    unit_price_paise: Money | None = None
    max_paise: Annotated[int, Field(strict=True, gt=0, le=1_000_000_000)] | None = None
    daily_paise: Money | None = None
    monthly_paise: Money | None = None
    daily_attempts: Annotated[int, Field(strict=True, ge=0, le=100_000)] | None = None
    monthly_attempts: Annotated[int, Field(strict=True, ge=0, le=1_000_000)] | None = None

    @model_validator(mode="after")
    def fields_for_action(self):
        expected = {
            "complimentary": {"until"},
            "expense": {"reference", "amount_paise"},
            "cost_limit": {"kind", "max_paise", "unit_price_paise", "daily_paise", "monthly_paise", "daily_attempts", "monthly_attempts"},
        }
        supplied = set(self.model_dump(exclude_none=True)) - {"action", "reason"}
        if supplied != expected[self.action]:
            raise ValueError("Invalid details for commercial action")
        if self.action == "cost_limit" and (self.daily_paise > self.monthly_paise or self.daily_attempts > self.monthly_attempts or self.unit_price_paise > self.max_paise):
            raise ValueError("Invalid spending limits")
        return self


async def owner_rpc(name, business, authorization, **params):
    core = gmail.core()
    user = await core.user_id(authorization)
    return billing.auth_result(await core.rpc(name, {"p_user": user, "p_business": str(business), **params}))


@router.get("/workspaces/{business}/commercial")
async def summary(business: UUID, authorization: Auth = None):
    state = await owner_rpc("commercial_summary", business, authorization)
    return gmail.no_cache({**state, "checkout_enabled": billing.payment_enabled()})


@router.post("/workspaces/{business}/commercial/activate")
async def activate(business: UUID, authorization: Auth = None):
    return gmail.no_cache(await owner_rpc("commercial_activate", business, authorization))


@router.put("/workspaces/{business}/commercial/limits")
async def limits(business: UUID, body: Limits, authorization: Auth = None):
    return gmail.no_cache(await owner_rpc("commercial_limits", business, authorization,
                                          p_daily=body.daily_paise, p_monthly=body.monthly_paise))


@router.get("/workspaces/{business}/billing/{invoice}/document")
async def document(business: UUID, invoice: UUID, authorization: Auth = None):
    record = await owner_rpc("commercial_invoice", business, authorization, p_invoice=str(invoice))
    row = record["invoice"]

    def money(paise):
        return f"₹{Decimal(paise) / 100:,.2f}"

    details = [
        ("Business", record["business_name"]), ("Invoice", str(invoice)), ("Period", row["period"]),
        ("Status", row["status"]), ("Charge", row["kind"]),
    ]
    if row["kind"] == "rental":
        details.append(("Rental before tax", money(row["total_paise"] - row["tax_paise"])))
    else:
        details.extend([("Platform", money(row["platform_paise"])), ("Usage and services", money(row["usage_paise"]))])
    details.extend([("Tax component", money(row["tax_paise"])), ("Amount payable", money(row["total_paise"]))])
    lines = "".join(f"<tr><th scope='row'>{label}</th><td>{escape(str(value))}</td></tr>" for label, value in details)
    return HTMLResponse("<!doctype html><html lang='en'><meta charset='utf-8'><title>Sagi invoice</title>"
                        f"<h1>Sagi invoice</h1><table>{lines}</table></html>",
                        headers={"Content-Disposition": f'attachment; filename="Sagi-{invoice}.html"',
                                 "Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'"})


@router.get("/admin/api/workspaces/{business}/commercial")
async def operator_summary(business: UUID, authorization: Auth = None):
    uid = await admin.actor(authorization)
    return admin.result(await gmail.core().rpc("commercial_admin_summary", {"p_actor": uid, "p_business": str(business)}))


class ReservationReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    kind: Literal["ai", "email", "call", "verification_email", "sms", "marketing_email", "whatsapp", "media_upload", "media_download"]
    source_id: UUID
    exclusive_tax_bps: Annotated[int, Field(strict=True, ge=0, le=10000)]
    reference: str = Field(min_length=5, max_length=150)


@router.get("/admin/api/workspaces/{business}/commercial/reservations")
async def open_reservations(business: UUID, offset: Annotated[int, Query(ge=0, le=2147483647)] = 0, authorization: Auth = None):
    uid = await admin.actor(authorization)
    return admin.result(await gmail.core().rpc("rc7_reservation_review", {
        "p_actor": uid, "p_business": str(business), "p_offset": offset,
    }))


@router.post("/admin/api/workspaces/{business}/commercial/reservations")
async def reconcile_reservation(business: UUID, body: ReservationReceipt, authorization: Auth = None):
    uid = await admin.actor(authorization)
    return admin.result(await gmail.core().rpc("rc7_reconcile_reservation", {
        "p_actor": uid, "p_business": str(business), "p_kind": body.kind, "p_source": str(body.source_id),
        "p_exclusive_tax_bps": body.exclusive_tax_bps, "p_reference": body.reference,
    }))


@router.post("/admin/api/workspaces/{business}/commercial")
async def operator_action(business: UUID, body: OperatorAction, authorization: Auth = None):
    uid = await admin.actor(authorization)
    data = body.model_dump(exclude={"action", "reason"}, exclude_none=True, mode="json")
    return admin.result(await gmail.core().rpc("commercial_admin_action", {"p_actor": uid, "p_business": str(business),
                            "p_action": body.action, "p_reason": body.reason, "p_data": data}))

