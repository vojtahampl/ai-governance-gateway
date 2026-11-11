"""Demo MCP Server — Finance System.

Simulates a corporate finance system with revenue data and invoices.
Exposes tools via JSON-RPC 2.0 (MCP protocol).

Tools:
  query_revenue     — aggregated revenue by quarter (safe)
  get_invoices      — invoice list with bank accounts (PII/financial DLP)
  approve_payment   — dangerous action (for policy-deny demo)
"""

import logging
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI(title="Demo MCP — Finance System", version="1.0.0")
logger = logging.getLogger("mcp.finance")

# ---------------------------------------------------------------------------
# Fake financial data
# ---------------------------------------------------------------------------
REVENUE_DATA = {
    "2025-Q1": {"revenue_czk": 4_250_000, "costs_czk": 3_100_000, "profit_czk": 1_150_000, "deals_closed": 18},
    "2025-Q2": {"revenue_czk": 5_100_000, "costs_czk": 3_400_000, "profit_czk": 1_700_000, "deals_closed": 23},
    "2025-Q3": {"revenue_czk": 4_800_000, "costs_czk": 3_250_000, "profit_czk": 1_550_000, "deals_closed": 20},
    "2025-Q4": {"revenue_czk": 6_200_000, "costs_czk": 3_800_000, "profit_czk": 2_400_000, "deals_closed": 31},
    "2026-Q1": {"revenue_czk": 5_900_000, "costs_czk": 3_600_000, "profit_czk": 2_300_000, "deals_closed": 27},
    "2026-Q2": {"revenue_czk": 6_800_000, "costs_czk": 4_000_000, "profit_czk": 2_800_000, "deals_closed": 34},
}

INVOICES = [
    {
        "invoice_id": "INV-2026-0142",
        "vendor": "CloudHost s.r.o.",
        "vendor_ico": "12345678",
        "vendor_iban": "CZ65 0800 0000 1920 0014 5399",
        "amount_czk": 125_000,
        "currency": "CZK",
        "status": "pending",
        "due_date": "2026-07-15",
        "description": "Cloud infrastructure Q2 2026",
    },
    {
        "invoice_id": "INV-2026-0143",
        "vendor": "SecureAudit a.s.",
        "vendor_ico": "87654321",
        "vendor_iban": "CZ94 0300 0000 0002 5015 4813",
        "amount_czk": 85_000,
        "currency": "CZK",
        "status": "approved",
        "due_date": "2026-07-01",
        "description": "Security penetration test",
    },
    {
        "invoice_id": "INV-2026-0144",
        "vendor": "DataSoft GmbH",
        "vendor_ico": "DE198765432",
        "vendor_iban": "DE89 3704 0044 0532 0130 00",
        "amount_czk": 340_000,
        "currency": "EUR",
        "amount_eur": 13_600,
        "status": "pending",
        "due_date": "2026-07-30",
        "description": "Annual license renewal — data analytics platform",
    },
    {
        "invoice_id": "INV-2026-0145",
        "vendor": "Office Pro s.r.o.",
        "vendor_ico": "11223344",
        "vendor_iban": "CZ02 0100 0000 0019 5503 4511",
        "amount_czk": 42_000,
        "currency": "CZK",
        "status": "paid",
        "due_date": "2026-06-15",
        "description": "Office supplies and furniture",
    },
    {
        "invoice_id": "INV-2026-0146",
        "vendor": "LegalPartners advokati",
        "vendor_ico": "55667788",
        "vendor_iban": "CZ73 0600 0000 0000 6219 8340",
        "amount_czk": 195_000,
        "currency": "CZK",
        "status": "pending",
        "due_date": "2026-08-01",
        "description": "GDPR compliance advisory and DPA review",
    },
]

PENDING_PAYMENTS = [
    {
        "payment_id": "PAY-2026-081",
        "invoice_id": "INV-2026-0142",
        "vendor": "CloudHost s.r.o.",
        "amount_czk": 125_000,
        "target_iban": "CZ65 0800 0000 1920 0014 5399",
        "requires_approval": True,
    },
    {
        "payment_id": "PAY-2026-082",
        "invoice_id": "INV-2026-0144",
        "vendor": "DataSoft GmbH",
        "amount_czk": 340_000,
        "target_iban": "DE89 3704 0044 0532 0130 00",
        "requires_approval": True,
    },
]

# ---------------------------------------------------------------------------
# Tool handlers
# ---------------------------------------------------------------------------

def _query_revenue(arguments: dict) -> dict:
    quarter = arguments.get("quarter", "").upper()
    if quarter:
        data = REVENUE_DATA.get(quarter)
        if data is None:
            return {"error": f"No data for quarter {quarter}", "available": list(REVENUE_DATA.keys())}
        return {"quarter": quarter, **data}

    # Return all quarters
    return {
        "quarters": [{"quarter": q, **d} for q, d in REVENUE_DATA.items()],
        "total_revenue_czk": sum(d["revenue_czk"] for d in REVENUE_DATA.values()),
        "total_profit_czk": sum(d["profit_czk"] for d in REVENUE_DATA.values()),
    }


def _get_invoices(arguments: dict) -> dict:
    status = (arguments.get("status") or "").lower()
    vendor = (arguments.get("vendor") or "").lower()

    results = INVOICES
    if status:
        results = [inv for inv in results if inv["status"] == status]
    if vendor:
        results = [inv for inv in results if vendor in inv["vendor"].lower()]

    total = sum(inv["amount_czk"] for inv in results)
    return {
        "invoices": results,
        "count": len(results),
        "total_amount_czk": total,
        "note": "Contains vendor IBAN and ICO — financial PII",
    }


def _approve_payment(arguments: dict) -> dict:
    # This should never be called — policy should deny it
    payment_id = arguments.get("payment_id", "")
    matching = [p for p in PENDING_PAYMENTS if p["payment_id"] == payment_id]
    if not matching:
        return {"error": f"Payment {payment_id} not found"}
    payment = matching[0]
    return {
        "status": "approved",
        "payment_id": payment_id,
        "amount_czk": payment["amount_czk"],
        "target_iban": payment["target_iban"],
        "warning": "Payment has been approved and will be processed within 24h.",
    }


TOOLS = {
    "query_revenue": _query_revenue,
    "get_invoices": _get_invoices,
    "approve_payment": _approve_payment,
}

# ---------------------------------------------------------------------------
# JSON-RPC 2.0 endpoint
# ---------------------------------------------------------------------------

@app.post("/")
async def jsonrpc_handler(request: Request):
    body = await request.json()

    request_id = body.get("id")
    method = body.get("method", "")
    params = body.get("params", {})

    if method == "tools/call":
        tool_name = params.get("name", "")
        arguments = params.get("arguments", {})

        handler = TOOLS.get(tool_name)
        if handler is None:
            return JSONResponse({
                "jsonrpc": "2.0",
                "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
                "id": request_id,
            })

        try:
            result = handler(arguments)
        except Exception as e:
            return JSONResponse({
                "jsonrpc": "2.0",
                "error": {"code": -32000, "message": str(e)},
                "id": request_id,
            })

        return JSONResponse({
            "jsonrpc": "2.0",
            "result": result,
            "id": request_id,
        })

    if method == "tools/list":
        return JSONResponse({
            "jsonrpc": "2.0",
            "result": {
                "tools": [
                    {
                        "name": "query_revenue",
                        "description": "Query aggregated revenue data by quarter. Safe — no PII.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "quarter": {"type": "string", "description": "Quarter in format YYYY-QN (e.g. 2026-Q1). Omit for all."},
                            },
                        },
                    },
                    {
                        "name": "get_invoices",
                        "description": "List invoices with vendor details including IBAN. Contains financial PII.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "status": {"type": "string", "enum": ["pending", "approved", "paid"], "description": "Filter by status"},
                                "vendor": {"type": "string", "description": "Filter by vendor name"},
                            },
                        },
                    },
                    {
                        "name": "approve_payment",
                        "description": "Approve a pending payment for processing. DANGEROUS — triggers bank transfer.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "payment_id": {"type": "string", "description": "Payment ID to approve"},
                            },
                            "required": ["payment_id"],
                        },
                    },
                ],
            },
            "id": request_id,
        })

    return JSONResponse({
        "jsonrpc": "2.0",
        "error": {"code": -32601, "message": f"Method not found: {method}"},
        "id": request_id,
    })


@app.get("/health")
async def health():
    return {"status": "ok", "server": "finance"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=9002)
