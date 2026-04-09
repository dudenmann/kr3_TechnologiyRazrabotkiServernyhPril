import os
import secrets
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional

import jwt
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.openapi.utils import get_openapi
from fastapi.security import HTTPAuthorizationCredentials, HTTPBasic, HTTPBasicCredentials, HTTPBearer
from passlib.context import CryptContext
from pydantic import BaseModel, Field

from database import get_db_connection, init_db


load_dotenv()

MODE = os.getenv("MODE", "DEV").upper()
DOCS_USER = os.getenv("DOCS_USER", "admin")
DOCS_PASSWORD = os.getenv("DOCS_PASSWORD", "admin")
JWT_SECRET = os.getenv("JWT_SECRET", "change-me")
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = 30

if MODE not in {"DEV", "PROD"}:
    raise RuntimeError("MODE must be DEV or PROD")

app = FastAPI(title="KR3 FastAPI", docs_url=None, redoc_url=None, openapi_url=None)
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
basic_security = HTTPBasic(auto_error=False)
docs_security = HTTPBasic(auto_error=False)
bearer_security = HTTPBearer(auto_error=False)

# In-memory stores for tasks 6.2/6.5/7.1
fake_users_db: dict[str, dict[str, Any]] = {}
rate_limit_state: dict[tuple[str, str], list[float]] = defaultdict(list)

ROLE_PERMISSIONS = {
    "admin": {"create", "read", "update", "delete"},
    "user": {"read", "update"},
    "guest": {"read"},
}


class UserBase(BaseModel):
    username: str = Field(min_length=1)


class User(UserBase):
    password: str = Field(min_length=1)
    role: str = Field(default="user")


class UserInDB(UserBase):
    hashed_password: str
    role: str


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class TodoCreate(BaseModel):
    title: str
    description: str


class TodoUpdate(BaseModel):
    title: str
    description: str
    completed: bool


class TodoOut(BaseModel):
    id: int
    title: str
    description: str
    completed: bool


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def find_user_case_sensitive(username: str) -> Optional[dict[str, Any]]:
    for stored_username, user_data in fake_users_db.items():
        if secrets.compare_digest(stored_username, username):
            return user_data
    return None


def raise_basic_auth_error() -> None:
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid credentials",
        headers={"WWW-Authenticate": "Basic"},
    )


def docs_auth(credentials: Optional[HTTPBasicCredentials] = Depends(docs_security)) -> str:
    if MODE != "DEV":
        raise HTTPException(status_code=404, detail="Not Found")

    if not credentials:
        raise_basic_auth_error()

    valid_user = secrets.compare_digest(credentials.username, DOCS_USER)
    valid_password = secrets.compare_digest(credentials.password, DOCS_PASSWORD)
    if not (valid_user and valid_password):
        raise_basic_auth_error()

    return credentials.username


def auth_user(credentials: Optional[HTTPBasicCredentials] = Depends(basic_security)) -> UserInDB:
    if not credentials:
        raise_basic_auth_error()

    user_data = find_user_case_sensitive(credentials.username)
    if not user_data:
        raise_basic_auth_error()

    if not verify_password(credentials.password, user_data["hashed_password"]):
        raise_basic_auth_error()

    return UserInDB(
        username=credentials.username,
        hashed_password=user_data["hashed_password"],
        role=user_data.get("role", "user"),
    )


def ensure_role_exists(role: str) -> None:
    if role not in ROLE_PERMISSIONS:
        raise HTTPException(status_code=400, detail="Role must be one of: admin, user, guest")


def create_access_token(username: str, role: str, expires_minutes: int = JWT_EXPIRE_MINUTES) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": username,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": now + timedelta(minutes=expires_minutes),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any]:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")


def get_current_user(credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_security)) -> dict[str, Any]:
    if not credentials:
        raise HTTPException(status_code=401, detail="Missing token")
    return decode_access_token(credentials.credentials)


def require_roles(*roles: str) -> Callable[[dict[str, Any]], dict[str, Any]]:
    def checker(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        if current_user.get("role") not in roles:
            raise HTTPException(status_code=403, detail="Forbidden: insufficient role")
        return current_user

    return checker


def enforce_rate_limit(request: Request, endpoint_key: str, limit: int, window_seconds: int = 60) -> None:
    now = time.time()
    ip = request.client.host if request.client else "unknown"
    key = (ip, endpoint_key)
    timestamps = [ts for ts in rate_limit_state[key] if now - ts < window_seconds]
    if len(timestamps) >= limit:
        raise HTTPException(status_code=429, detail="Too many requests")
    timestamps.append(now)
    rate_limit_state[key] = timestamps


def sqlite_insert_user_plain(username: str, password: str) -> None:
    conn = get_db_connection()
    try:
        conn.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, password))
        conn.commit()
    finally:
        conn.close()


def map_todo_row(row: Any) -> TodoOut:
    return TodoOut(
        id=row["id"],
        title=row["title"],
        description=row["description"],
        completed=bool(row["completed"]),
    )


@app.on_event("startup")
def on_startup() -> None:
    init_db()

if MODE == "DEV":
    @app.get("/docs", include_in_schema=False)
    def custom_docs(_: str = Depends(docs_auth)) -> Response:
        return get_swagger_ui_html(openapi_url="/openapi.json", title="KR3 API Docs")


    @app.get("/openapi.json", include_in_schema=False)
    def custom_openapi(_: str = Depends(docs_auth)) -> dict[str, Any]:
        return get_openapi(
            title=app.title,
            version="1.0.0",
            routes=app.routes,
            description="Control work #3 implementation",
        )


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "mode": MODE}

@app.post("/register", status_code=201)
def register(user: User, request: Request) -> dict[str, str]:
    enforce_rate_limit(request, endpoint_key="register", limit=1, window_seconds=60)
    ensure_role_exists(user.role)

    if find_user_case_sensitive(user.username):
        raise HTTPException(status_code=409, detail="User already exists")

    fake_users_db[user.username] = {
        "hashed_password": hash_password(user.password),
        "role": user.role,
    }

    sqlite_insert_user_plain(user.username, user.password)

    return {"message": "New user created"}

@app.get("/login")
def basic_login(current_user: UserInDB = Depends(auth_user)) -> dict[str, str]:
    return {
        "message": f"Welcome, {current_user.username}!",
        "secret": "You got my secret, welcome",
    }

@app.post("/login", response_model=TokenResponse)
def jwt_login(payload: LoginRequest, request: Request) -> TokenResponse:
    enforce_rate_limit(request, endpoint_key="jwt_login", limit=5, window_seconds=60)

    user_data = find_user_case_sensitive(payload.username)
    if not user_data:
        raise HTTPException(status_code=404, detail="User not found")

    if not verify_password(payload.password, user_data["hashed_password"]):
        raise HTTPException(status_code=401, detail="Authorization failed")

    token = create_access_token(username=payload.username, role=user_data.get("role", "user"))
    return TokenResponse(access_token=token)

@app.get("/protected_resource")
def protected_resource(
    current_user: dict[str, Any] = Depends(require_roles("admin", "user")),
) -> dict[str, str]:
    return {"message": f"Access granted for {current_user['sub']} ({current_user['role']})"}

@app.post("/admin/resource")
def admin_create_resource(current_user: dict[str, Any] = Depends(require_roles("admin"))) -> dict[str, str]:
    return {"message": f"Admin CRUD operation completed by {current_user['sub']}"}


@app.put("/user/resource")
def user_update_resource(current_user: dict[str, Any] = Depends(require_roles("admin", "user"))) -> dict[str, str]:
    return {"message": f"Update permitted for {current_user['sub']} ({current_user['role']})"}


@app.get("/guest/resource")
def guest_read_resource(current_user: dict[str, Any] = Depends(require_roles("admin", "user", "guest"))) -> dict[str, str]:
    return {"message": f"Read permitted for {current_user['sub']} ({current_user['role']})"}

@app.post("/todos", response_model=TodoOut, status_code=201)
def create_todo(todo: TodoCreate) -> TodoOut:
    conn = get_db_connection()
    try:
        cursor = conn.execute(
            "INSERT INTO todos (title, description, completed) VALUES (?, ?, ?)",
            (todo.title, todo.description, 0),
        )
        conn.commit()
        todo_id = cursor.lastrowid
        row = conn.execute("SELECT id, title, description, completed FROM todos WHERE id = ?", (todo_id,)).fetchone()
        return map_todo_row(row)
    finally:
        conn.close()


@app.get("/todos/{todo_id}", response_model=TodoOut)
def get_todo(todo_id: int) -> TodoOut:
    conn = get_db_connection()
    try:
        row = conn.execute("SELECT id, title, description, completed FROM todos WHERE id = ?", (todo_id,)).fetchone()
    finally:
        conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Todo not found")
    return map_todo_row(row)


@app.put("/todos/{todo_id}", response_model=TodoOut)
def update_todo(todo_id: int, payload: TodoUpdate) -> TodoOut:
    conn = get_db_connection()
    try:
        existing = conn.execute("SELECT id FROM todos WHERE id = ?", (todo_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Todo not found")

        conn.execute(
            "UPDATE todos SET title = ?, description = ?, completed = ? WHERE id = ?",
            (payload.title, payload.description, int(payload.completed), todo_id),
        )
        conn.commit()
        row = conn.execute("SELECT id, title, description, completed FROM todos WHERE id = ?", (todo_id,)).fetchone()
        return map_todo_row(row)
    finally:
        conn.close()


@app.delete("/todos/{todo_id}")
def delete_todo(todo_id: int) -> dict[str, str]:
    conn = get_db_connection()
    try:
        existing = conn.execute("SELECT id FROM todos WHERE id = ?", (todo_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Todo not found")

        conn.execute("DELETE FROM todos WHERE id = ?", (todo_id,))
        conn.commit()
        return {"message": "Todo deleted successfully"}
    finally:
        conn.close()
