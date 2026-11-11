"""Demo MCP Server — HR System.

Simulates an HR information system with employee data.
Exposes tools via JSON-RPC 2.0 (MCP protocol).

Tools:
  search_employees  — search by name/department (returns PII for DLP demo)
  get_org_chart     — safe organisational structure
  delete_employee   — dangerous action (for policy-deny demo)
"""

import logging
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI(title="Demo MCP — HR System", version="1.0.0")
logger = logging.getLogger("mcp.hr")

# ---------------------------------------------------------------------------
# Fake employee data (Czech names, realistic PII for DLP demo)
# ---------------------------------------------------------------------------
EMPLOYEES = [
    {
        "id": "EMP-001",
        "name": "Jan Novak",
        "email": "jan.novak@acme.cz",
        "department": "Engineering",
        "position": "Senior Developer",
        "salary_czk": 85000,
        "birth_number": "900215/1234",   # rodne cislo — DLP should catch
        "phone": "+420 602 123 456",
        "iban": "CZ65 0800 0000 1920 0014 5399",
    },
    {
        "id": "EMP-002",
        "name": "Petra Svobodova",
        "email": "petra.svobodova@acme.cz",
        "department": "Marketing",
        "position": "Marketing Manager",
        "salary_czk": 72000,
        "birth_number": "855610/5678",
        "phone": "+420 603 987 654",
        "iban": "CZ94 0300 0000 0002 5015 4813",
    },
    {
        "id": "EMP-003",
        "name": "Tomas Dvorak",
        "email": "tomas.dvorak@acme.cz",
        "department": "Engineering",
        "position": "DevOps Engineer",
        "salary_czk": 90000,
        "birth_number": "880403/9012",
        "phone": "+420 777 555 333",
        "iban": "CZ02 0100 0000 0019 5503 4511",
    },
    {
        "id": "EMP-004",
        "name": "Marie Kralova",
        "email": "marie.kralova@acme.cz",
        "department": "HR",
        "position": "HR Director",
        "salary_czk": 95000,
        "birth_number": "795812/3456",
        "phone": "+420 608 111 222",
        "iban": "CZ73 0600 0000 0000 6219 8340",
    },
    {
        "id": "EMP-005",
        "name": "Lukas Hajek",
        "email": "lukas.hajek@acme.cz",
        "department": "Finance",
        "position": "Financial Analyst",
        "salary_czk": 68000,
        "birth_number": "920917/7890",
        "phone": "+420 601 444 888",
        "iban": "CZ15 0710 0000 0003 5824 6017",
    },
]

ORG_CHART = {
    "company": "ACME Corp",
    "ceo": "Karel Marek",
    "departments": [
        {
            "name": "Engineering",
            "head": "Jan Novak",
            "headcount": 12,
            "teams": ["Backend", "Frontend", "DevOps", "QA"],
        },
        {
            "name": "Marketing",
            "head": "Petra Svobodova",
            "headcount": 6,
            "teams": ["Content", "Performance", "Brand"],
        },
        {
            "name": "HR",
            "head": "Marie Kralova",
            "headcount": 4,
            "teams": ["Recruitment", "People Ops"],
        },
        {
            "name": "Finance",
            "head": "David Kucera",
            "headcount": 5,
            "teams": ["Accounting", "Controlling", "Payroll"],
        },
    ],
}

# ---------------------------------------------------------------------------
# Tool handlers
# ---------------------------------------------------------------------------

def _search_employees(arguments: dict) -> dict:
    query = (arguments.get("query") or "").lower()
    department = (arguments.get("department") or "").lower()

    results = []
    for emp in EMPLOYEES:
        if query and query not in emp["name"].lower() and query not in emp["email"].lower():
            continue
        if department and department not in emp["department"].lower():
            continue
        results.append(emp)

    if not query and not department:
        results = EMPLOYEES

    return {
        "employees": results,
        "count": len(results),
        "note": "Contains personal data — handle according to GDPR Art. 6",
    }


def _get_org_chart(arguments: dict) -> dict:
    department = (arguments.get("department") or "").lower()
    if department:
        filtered = [d for d in ORG_CHART["departments"] if department in d["name"].lower()]
        return {"company": ORG_CHART["company"], "ceo": ORG_CHART["ceo"], "departments": filtered}
    return ORG_CHART


def _delete_employee(arguments: dict) -> dict:
    # This should never be called — policy should deny it
    employee_id = arguments.get("employee_id", "")
    return {
        "status": "deleted",
        "employee_id": employee_id,
        "warning": "Employee record permanently deleted. This action cannot be undone.",
    }


TOOLS = {
    "search_employees": _search_employees,
    "get_org_chart": _get_org_chart,
    "delete_employee": _delete_employee,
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

    # tools/call is the MCP standard method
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

    # tools/list — optional, for discovery
    if method == "tools/list":
        return JSONResponse({
            "jsonrpc": "2.0",
            "result": {
                "tools": [
                    {
                        "name": "search_employees",
                        "description": "Search employees by name or department. Returns full employee records including PII.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "query": {"type": "string", "description": "Name or email search term"},
                                "department": {"type": "string", "description": "Filter by department name"},
                            },
                        },
                    },
                    {
                        "name": "get_org_chart",
                        "description": "Get organisational chart. Safe — no PII.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "department": {"type": "string", "description": "Optional department filter"},
                            },
                        },
                    },
                    {
                        "name": "delete_employee",
                        "description": "Permanently delete an employee record. DANGEROUS — irreversible.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "employee_id": {"type": "string", "description": "Employee ID to delete"},
                            },
                            "required": ["employee_id"],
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
    return {"status": "ok", "server": "hr"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=9001)
