# PulseOps SaaS Platform

Multi-tenant SaaS incident management and SLA telemetry platform with PBKDF2 auth, tenant isolation, and FastAPI.

## Tech Stack

Python 3.11 · FastAPI · SQLite · PBKDF2-HMAC · Pydantic · Docker · pytest

## Architecture

```mermaid
flowchart LR
    Client[Client / CLI] --> API[FastAPI Layer & Auth]
    API --> Core[Core Engine / Agents]
    Core --> Store[(SQLite / Index)]
```

## Installation & Environment Variables

```bash
git clone https://github.com/Xtalber/pulseops-saas-platform.git
cd pulseops-saas-platform
pip install -r requirements.txt
uvicorn src.api:app --reload
```

## Testing

```bash
pytest -v
```

## Deployment (Docker)

```bash
docker build -t pulseops-saas-platform .
docker run -p 8000:8000 pulseops-saas-platform
```

## License

MIT License — see [LICENSE](LICENSE).
