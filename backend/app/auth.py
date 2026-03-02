from datetime import datetime, timedelta
from jose import jwt
from passlib.context import CryptContext
import os

# Load .env FIRST so SECRET_KEY is available before the module-level os.getenv below
try:
    from dotenv import load_dotenv
    load_dotenv(dotenv_path=os.path.join(os.path.dirname(os.path.dirname(__file__)), ".env"))
except ImportError:
    pass

# In production, ALWAYS set SECRET_KEY env var to a strong random string.
# Generate one with:  python -c "import secrets; print(secrets.token_hex(64))"
# IMPORTANT: Do NOT use secrets.token_hex() as default here — it generates a
# different key on every import/reload, invalidating all existing JWT tokens.
SECRET_KEY = os.getenv("SECRET_KEY", "dev-insecure-key-change-in-production")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60"))

pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")

def hash_password(password: str):
    return pwd_context.hash(password)

def verify_password(password: str, hashed: str):
    return pwd_context.verify(password, hashed)

def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def decode_token(token: str):
    return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

