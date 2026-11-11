"""Compliance API — aggregated from sub-modules."""

from fastapi import APIRouter

from app.api.v1.compliance.breach import router as breach_router
from app.api.v1.compliance.dpa import router as dpa_router
from app.api.v1.compliance.dsar import router as dsar_router
from app.api.v1.compliance.exports import router as exports_router
from app.api.v1.compliance.operations import router as operations_router
from app.api.v1.compliance.purposes import router as purposes_router
from app.api.v1.compliance.status import router as status_router

# Re-export all routers for backward compatibility
routers = [status_router, exports_router, dsar_router, dpa_router, breach_router, purposes_router, operations_router]

# Legacy single-router interface: create a combined router that includes all sub-routers.
# This allows main.py to keep using `admin_compliance.router` if desired.
router = APIRouter()
for _sub_router in routers:
    router.include_router(_sub_router)
