# RansomwareGuard AI

## Quick Start (Development)

```powershell
python setup_dev.py
```

Then in two terminals:

```powershell
# Terminal 1 — Backend
cd backend
.\venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000

# Terminal 2 — Frontend
cd frontend_app
npm run dev
```

- Dashboard: http://localhost:5173 (or 5174)
- API Docs: http://localhost:8000/docs
- Login: `admin` / `admin123` *(change in `backend/.env`)*

---

## Production Deployment (Docker)

### 1. Configure environment

```powershell
cp .env.example .env
# Edit .env — set strong passwords and SECRET_KEY
```

Generate a secure secret key:
```python
python -c "import secrets; print(secrets.token_hex(64))"
```

### 2. Start all services

```powershell
docker-compose up --build -d
```

This starts:
| Service | URL |
|---------|-----|
| Frontend (nginx) | http://localhost |
| Backend API | http://localhost/api |
| API Docs | http://localhost/api/docs |
| PostgreSQL | port 5432 (internal) |
| Redis | port 6379 (internal) |

### 3. Create admin user

The `ADMIN_USERNAME` / `ADMIN_PASSWORD` from `.env` are automatically seeded on first start.

### 4. Stop services

```powershell
docker-compose down
# To also remove database volume:
docker-compose down -v
```

---

## Project Structure

```
├── backend/            FastAPI + ML detection engine
│   ├── app/            Application code
│   ├── models/         Trained ML model (.pkl)
│   ├── train_model.py  Model training script
│   └── requirements.txt
├── frontend_app/       React + Vite dashboard
│   └── src/App.jsx     All pages and components
├── docker-compose.yml  Full stack orchestration
├── nginx.conf          Reverse proxy + rate limiting
├── setup_dev.py        One-shot dev environment setup
└── .env.example        Environment variable template
```

---

## Security Notes (Production)

- Set `SECRET_KEY` to a 64-byte random hex string
- Set `ADMIN_PASSWORD` to a strong password (16+ chars)
- Set `ALLOWED_ORIGINS` to your actual domain
- Enable TLS via a reverse proxy (Caddy / Let's Encrypt recommended)
- Change `POSTGRES_PASSWORD` from the default

---

## Architecture

```
nginx (port 80)
  ├── / → React SPA (static)
  └── /api/ → FastAPI (Gunicorn + 4 Uvicorn workers)
                  ├── PostgreSQL (persistence)
                  ├── Redis (WS broadcast)
                  └── ML Engine (Random Forest + XGBoost)
```
