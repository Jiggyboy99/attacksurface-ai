# \# AttackSurface AI

# 

# \## Stack

# \- Python 3.11 / FastAPI backend

# \- SQLite database via SQLAlchemy

# \- subfinder, httpx, nmap, nuclei (CLI recon tools)

# \- Claude API for AI triage

# \- Docker Compose for deployment

# \- n8n for workflow orchestration

# 

# \## Conventions

# \- Async functions where possible

# \- All subprocess calls have timeouts

# \- Every function has a docstring

# \- Errors are caught and logged, never swallowed

# \- Environment variables loaded from .env

# 

# \## Key files

# \- backend/main.py — FastAPI entry point

# \- backend/scanner.py — recon tool wrappers

# \- backend/ai\_agent.py — Claude API logic

\- backend/vuln\_scanner.py — nuclei integration
EOF
===



