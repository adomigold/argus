# OSINT Intelligence Platform

Production-grade Open Source Intelligence platform for cybersecurity, fraud detection, and investigative analytics.

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────┐
│                         API GATEWAY (FastAPI)                        │
│              REST + GraphQL │ JWT/RBAC │ Rate Limiting               │
└────────────────────────────┬────────────────────────────────────────┘
                             │
        ┌────────────────────┼────────────────────┐
        │                    │                    │
┌───────▼───────┐  ┌─────────▼────────┐  ┌───────▼────────┐
│  INGESTION    │  │  GRAPH BUILDER   │  │ SEARCH ENGINE  │
│  SERVICE      │  │  SERVICE         │  │ SERVICE        │
│  (Scrapy/     │  │  (Neo4j)         │  │ (OpenSearch +  │
│   Playwright) │  │                  │  │  pgvector)     │
└───────┬───────┘  └─────────┬────────┘  └───────┬────────┘
        │                    │                    │
        └────────────────────┼────────────────────┘
                             │
                    ┌────────▼────────┐
                    │   KAFKA BUS     │
                    │  (Event Stream) │
                    └────────┬────────┘
                             │
        ┌────────────────────┼────────────────────┐
        │                    │                    │
┌───────▼───────┐  ┌─────────▼────────┐  ┌───────▼────────┐
│  AI INTEL     │  │  ALERT ENGINE    │  │  IDENTITY      │
│  SERVICE      │  │  SERVICE         │  │  RESOLVER      │
│  (LLM+Vector) │  │  (Rules Engine)  │  │  SERVICE       │
└───────────────┘  └──────────────────┘  └────────────────┘

Storage Layer:
  PostgreSQL (relational/audit)  Neo4j (graph)
  OpenSearch (full-text)         Redis (cache/sessions)
  S3 (object storage)            pgvector (embeddings)
```

## Services

| Service | Port | Description |
|---------|------|-------------|
| api-gateway | 8000 | Main REST/GraphQL API |
| ingestion | 8001 | Data collection & normalization |
| graph-builder | 8002 | Knowledge graph management |
| search-engine | 8003 | Search & semantic query |
| ai-intelligence | 8004 | LLM analysis & risk scoring |
| alert-engine | 8005 | Watchlists & real-time alerts |
| identity-resolver | 8006 | Entity deduplication & linking |
| frontend | 3000 | React investigation dashboard |

## Quick Start (Development)

```bash
# 1. Clone and setup
git clone <repo>
cd osint-platform

# 2. Configure environment
cp .env.example .env
# Edit .env with your API keys

# 3. Start all services
docker-compose up -d

# 4. Initialize databases
./infrastructure/scripts/init-db.sh

# 5. Access dashboard
open http://localhost:3000
```

## Production Deployment

See `infrastructure/kubernetes/` for full K8s manifests.

```bash
# Deploy to Kubernetes
kubectl apply -f infrastructure/kubernetes/namespace.yaml
kubectl apply -f infrastructure/kubernetes/
```