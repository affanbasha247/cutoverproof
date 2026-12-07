# Changelog

All notable changes to CutoverProof are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project intends to use semantic versioning once releases begin.

## [Unreleased]

### Added

- Typed deployment actions, per-category propagation, active-session re-evaluation, deterministic failure profiles, and snapshot rollback.
- Safe deployment planner with exhaustive small-order search, bounded beam fallback, authored/reverse/deny-first baselines, legitimate-access constraints, and failure-exposure reporting.
- Canonical IAM policy and scenario models with preserved raw evidence.
- Local policy loader with readable validation errors, ARN derivation, and unsupported-condition tracking.
- Deterministic effective-permission evaluator for identity, trust, S3 bucket, KMS key, and KMS grant decisions.
- Permission diff with added, removed, unchanged, modified, surviving, and dangerous change categories.
- Cycle-safe authorization graph and attack-path simulation with edge-level evidence.
- Z3 reachability verification with SAT, UNSAT, UNKNOWN, and traceable counterexamples.
- Scenario fixtures for a surviving role path and a safe cutover.
- Configuration, Simulation, Z3 Verification, and Planner screens now display real engine results.
- Versioned, append-only JSON report generation with a dedicated report page, SVG authorization graph, path evidence, recommendations, assumptions, and JSON download.
- Reproducible Phase 7 evaluation harness comparing authored, deny-first, and planned orders over a local synthetic suite, with JSON and Markdown output.
- Planner-window scenario where the authored order is unsafe and a planned order is safe.
- 76 backend tests covering the analysis, transition, planning, reporting, and evaluation pipeline.

## [0.1.0] - 2026-11-17

### Added

- Local FastAPI service with health, overview, configuration inventory, and report endpoints.
- Report-derived dashboard totals with an explicit `no_data` state.
- Six-screen React and TypeScript dashboard: Overview, Configuration, Attack Simulation, Z3 Verification, Deployment Planner, and Security Reports.
- Cobalt design system with portable tokens in `frontend/src/tokens.css`.
- Pytest coverage for API responses, report aggregation, configuration metadata, and report path traversal.
- GitHub CI for the backend test suite and frontend production build.

### Security

- No AWS credentials, network calls to AWS, Terraform execution, or remote deployment.
- Phase-gated endpoints return `501` instead of fabricated analysis results.
