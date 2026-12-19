"""Aggregate API router mounted under ``/api``."""

from fastapi import APIRouter

from app.api import analysis, configs, health, overview, planner, reports, scenarios, verification

api_router = APIRouter()
api_router.include_router(health.router, tags=["system"])
api_router.include_router(overview.router, tags=["overview"])
api_router.include_router(configs.router, tags=["configurations"])
api_router.include_router(reports.router, tags=["reports"])
api_router.include_router(planner.router, tags=["planner"])
api_router.include_router(scenarios.router, tags=["scenarios"])
api_router.include_router(analysis.router, tags=["analysis"])
api_router.include_router(verification.router, tags=["verification"])
