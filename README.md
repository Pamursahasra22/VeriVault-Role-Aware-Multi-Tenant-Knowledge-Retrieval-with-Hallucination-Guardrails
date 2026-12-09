# VeriVault

**Role-Aware Multi-Tenant Knowledge Retrieval with Hallucination Guardrails and Multi-Agent Verification**

VeriVault is an AI knowledge management platform for organizations. Users ask questions about internal documents and receive cited, verified answers based only on content they are authorized to access.

## Contents

- [Overview](#overview)
- [Key Features](#key-features)
- [Architecture](#architecture)
- [Technology Stack](#technology-stack)
- [Getting Started](#getting-started)
- [Configuration](#configuration)
- [Testing and Evaluation](#testing-and-evaluation)
- [Project Structure](#project-structure)
- [Documentation](#documentation)

## Overview

Organizations adopting Retrieval-Augmented Generation (RAG) face three problems:

| Problem | How VeriVault addresses it |
|---|---|
| Unauthorized access to confidential documents | PostgreSQL Row-Level Security filters by organization and role during retrieval |
| Hallucinated or unsupported answers | Claim-level verification with regeneration and a safe fallback |
| Limited transparency | Source citations, audit logs and analytics |

## Key Features

- **Multi-tenancy:** isolated users, documents, conversations and audit records for each organization
- **Role-based access control:** built-in and custom roles with permissions
- **Secure authentication:** password hashing, JWT access tokens and rotating refresh tokens
- **Document ingestion:** PDF, DOCX, TXT and CSV, processed in the background
- **Prompt-injection defenses:** screening of questions and documents, with evidence isolated from instructions
- **Answer verification:** DeBERTa-v3 natural language inference with number and negation checks
- **Monitoring:** audit logs, security events, rate limiting and performance dashboards



## Technology Stack

| Layer | Technologies |
|---|---|
| Frontend | Next.js 15, TypeScript, Tailwind CSS, Recharts |
| Backend | Python 3.11, FastAPI, SQLAlchemy 2.0, Alembic, LangGraph |
| Database | PostgreSQL 16, pgvector |
| Language model | Qwen 2.5 (via Ollama) |
| Deployment | Docker, Docker Compose |


### Installation

1. Clone the repository and open its folder.

2. Create your environment file:

   ```bash
   cp .env.example .env
   ```

3. Set strong, unique values for the database passwords, Redis password and `JWT_SECRET_KEY`. Update the connection URLs to match. A secret can be generated with:

   ```bash
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   ```

4. Build and start the services:

   ```bash
   docker compose up -d --build
   ```

5. Check that the system is ready:

   ```bash
   curl http://localhost:3000/api/v1/health/ready
   ```

6. Open http://localhost:3000 and register your organization.

## Configuration

Settings are read from `.env`.

| Variable | Purpose |
|---|---|
| `LLM_MODEL_NAME` | Ollama model. Use `qwen2.5:1.5b` on low-memory computers |
| `TOP_K_RETRIEVAL` | Number of passages retrieved per question |
| `LLM_MAX_TOKENS` | Maximum answer length |
| `MIN_FAITHFULNESS_SCORE` | Minimum score for an answer to pass |
| `MAX_REGENERATION_ATTEMPTS` | Retries when verification fails |
| `MAX_UPLOAD_FILE_SIZE_MB` | Largest accepted upload |


## Project Structure
├── backend/     FastAPI application, agents, tests and evaluation
├── frontend/    Next.js application
├── database/    Database scripts
├── docs/        Project documentation
└── docker-compose.yml
