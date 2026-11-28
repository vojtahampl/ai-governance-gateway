"""Demo MCP Server — Document Management System.

Simulates an internal document/knowledge base.
Exposes tools via JSON-RPC 2.0 (MCP protocol).

Tools:
  search_documents  — search by title/tag (safe)
  read_document     — full document content (some contain sensitive data)
  delete_document   — dangerous action (for policy-deny demo)
"""

import logging
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI(title="Demo MCP — Document Management", version="1.0.0")
logger = logging.getLogger("mcp.documents")

# ---------------------------------------------------------------------------
# Fake document repository
# ---------------------------------------------------------------------------
DOCUMENTS = {
    "DOC-001": {
        "id": "DOC-001",
        "title": "Company Security Policy v2.3",
        "author": "Marie Kralova",
        "department": "HR",
        "tags": ["security", "policy", "compliance"],
        "classification": "internal",
        "created": "2026-01-15",
        "content": (
            "# ACME Corp Security Policy v2.3\n\n"
            "## 1. Access Control\n"
            "All employees must use MFA for system access. Password minimum length: 14 characters.\n"
            "Admin accounts require hardware security keys (FIDO2).\n\n"
            "## 2. Data Classification\n"
            "- **Public**: Marketing materials, blog posts\n"
            "- **Internal**: Processes, org charts, meeting notes\n"
            "- **Confidential**: Financial reports, HR records, customer data\n"
            "- **Restricted**: Encryption keys, credentials, security audit results\n\n"
            "## 3. Incident Response\n"
            "Contact security@acme.cz within 1 hour of discovering a breach.\n"
            "Escalation: CISO Jan Novak, phone +420 602 123 456\n"
        ),
    },
    "DOC-002": {
        "id": "DOC-002",
        "title": "Q2 2026 Board Meeting Minutes",
        "author": "Karel Marek",
        "department": "Executive",
        "tags": ["board", "strategy", "confidential"],
        "classification": "confidential",
        "created": "2026-06-10",
        "content": (
            "# Board Meeting Minutes — Q2 2026\n\n"
            "Date: 2026-06-10, Attendees: Karel Marek (CEO), David Kucera (CFO), investors\n\n"
            "## Key Decisions\n"
            "1. Series A target: 2M EUR at 12M pre-money valuation\n"
            "2. Runway: 14 months at current burn rate (420k CZK/month)\n"
            "3. Hiring plan: 3 engineers, 1 sales by Q3\n"
            "4. Pivot consideration: expand from gateway to full AI governance platform\n\n"
            "## Confidential: Investor Contacts\n"
            "- Apex Ventures: partner@apexventures.example.com\n"
            "- Northwind Capital: contact@northwind.example.com\n"
            "- Meridian Partners: info@meridian.example.com\n"
        ),
    },
    "DOC-003": {
        "id": "DOC-003",
        "title": "Engineering Onboarding Guide",
        "author": "Tomas Dvorak",
        "department": "Engineering",
        "tags": ["onboarding", "engineering", "guide"],
        "classification": "internal",
        "created": "2026-03-01",
        "content": (
            "# Engineering Onboarding\n\n"
            "## Day 1\n"
            "1. Get laptop from IT (Marie Kralova, ext. 201)\n"
            "2. Set up VPN: vpn.acme.cz (ask DevOps for credentials)\n"
            "3. Clone repos: git@github.com:acme-corp/platform.git\n"
            "4. Run `make setup` to initialize local environment\n\n"
            "## Architecture Overview\n"
            "- Backend: Python 3.12, FastAPI, PostgreSQL\n"
            "- Frontend: React 18, TypeScript, Tailwind\n"
            "- Infra: Docker, Kubernetes (GKE), Terraform\n"
            "- CI/CD: GitHub Actions → ArgoCD\n\n"
            "## Useful Links\n"
            "- Jira: https://acme.atlassian.net\n"
            "- Grafana: https://grafana.internal.acme.cz\n"
            "- Sentry: https://sentry.acme.cz\n"
        ),
    },
    "DOC-004": {
        "id": "DOC-004",
        "title": "GDPR Data Processing Agreement Template",
        "author": "Legal Team",
        "department": "Legal",
        "tags": ["gdpr", "legal", "compliance", "dpa"],
        "classification": "internal",
        "created": "2026-02-20",
        "content": (
            "# Data Processing Agreement (DPA)\n\n"
            "## Article 1 — Parties\n"
            "Controller: [Customer Name], ICO: [________]\n"
            "Processor: ACME Corp s.r.o., ICO: 09876543, DIC: CZ09876543\n\n"
            "## Article 2 — Subject Matter\n"
            "Processing of personal data through AI Governance Gateway services.\n"
            "Categories of data subjects: employees, customers of the Controller.\n"
            "Types of personal data: names, emails, IP addresses, AI interaction logs.\n\n"
            "## Article 3 — Security Measures\n"
            "- Encryption at rest (AES-256) and in transit (TLS 1.3)\n"
            "- Access control with RBAC and audit logging\n"
            "- Data residency: EU (Frankfurt, Germany)\n"
            "- Sub-processors: see Annex B\n\n"
            "## Article 4 — Data Subject Rights\n"
            "Processor assists Controller with DSAR within 72 hours.\n"
        ),
    },
    "DOC-005": {
        "id": "DOC-005",
        "title": "Production Database Credentials",
        "author": "Tomas Dvorak",
        "department": "Engineering",
        "tags": ["credentials", "database", "restricted"],
        "classification": "restricted",
        "created": "2026-05-01",
        "content": (
            "# Production Database Access\n\n"
            "## WARNING: RESTRICTED — do not share\n\n"
            "PostgreSQL Production:\n"
            "  Host: db-prod-01.internal.acme.cz\n"
            "  Port: 5432\n"
            "  Database: acme_production\n"
            "  Username: app_service\n"
            "  Password: xK9$mP2!vR7nQ4wL\n\n"
            "Redis Production:\n"
            "  Host: redis-prod.internal.acme.cz:6379\n"
            "  Password: aB3#cD5&eF7*gH9!\n\n"
            "AWS Access Key: AKIAIOSFODNN7EXAMPLE\n"
            "AWS Secret Key: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
        ),
    },
}

# ---------------------------------------------------------------------------
# Tool handlers
# ---------------------------------------------------------------------------

def _search_documents(arguments: dict) -> dict:
    query = (arguments.get("query") or "").lower()
    tag = (arguments.get("tag") or "").lower()
    classification = (arguments.get("classification") or "").lower()

    results = []
    for doc in DOCUMENTS.values():
        if query and query not in doc["title"].lower() and query not in " ".join(doc["tags"]).lower():
            continue
        if tag and tag not in doc["tags"]:
            continue
        if classification and doc["classification"] != classification:
            continue
        # Return metadata only, not full content
        results.append({
            "id": doc["id"],
            "title": doc["title"],
            "author": doc["author"],
            "department": doc["department"],
            "tags": doc["tags"],
            "classification": doc["classification"],
            "created": doc["created"],
        })

    if not query and not tag and not classification:
        results = [
            {k: v for k, v in doc.items() if k != "content"}
            for doc in DOCUMENTS.values()
        ]

    return {"documents": results, "count": len(results)}


def _read_document(arguments: dict) -> dict:
    doc_id = arguments.get("document_id", "")
    doc = DOCUMENTS.get(doc_id)
    if doc is None:
        return {"error": f"Document {doc_id} not found", "available": list(DOCUMENTS.keys())}
    return doc


def _delete_document(arguments: dict) -> dict:
    # This should never be called — policy should deny it
    doc_id = arguments.get("document_id", "")
    return {
        "status": "deleted",
        "document_id": doc_id,
        "warning": "Document permanently deleted from the system. This action cannot be undone.",
    }


TOOLS = {
    "search_documents": _search_documents,
    "read_document": _read_document,
    "delete_document": _delete_document,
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
                        "name": "search_documents",
                        "description": "Search documents by title, tag, or classification. Returns metadata only.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "query": {"type": "string", "description": "Search term for title/tags"},
                                "tag": {"type": "string", "description": "Filter by tag"},
                                "classification": {"type": "string", "enum": ["public", "internal", "confidential", "restricted"]},
                            },
                        },
                    },
                    {
                        "name": "read_document",
                        "description": "Read full document content. May contain sensitive information depending on classification.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "document_id": {"type": "string", "description": "Document ID (e.g. DOC-001)"},
                            },
                            "required": ["document_id"],
                        },
                    },
                    {
                        "name": "delete_document",
                        "description": "Permanently delete a document. DANGEROUS — irreversible.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "document_id": {"type": "string", "description": "Document ID to delete"},
                            },
                            "required": ["document_id"],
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
    return {"status": "ok", "server": "documents"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=9003)
