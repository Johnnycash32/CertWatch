from app.routers.v1 import router as v1_router
from app.routers.auth import router as auth_router

__all__ = ["v1_router", "auth_router"]