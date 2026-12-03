import csv
import hashlib
import io
import os
import secrets
import sqlite3
from datetime import date, datetime, timedelta, timezone
from typing import Annotated, Optional

import jwt
from fastapi import Depends, FastAPI, HTTPException, Query, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

DB_FILE = "expenses.db"
SECRET = os.getenv("SECRET_KEY", "dev-secret-key-change-me")
ALGO = "HS256"

app = FastAPI(title="Expenses API")
security = HTTPBearer()


def get_db():
    conn = sqlite3.connect(DB_FILE, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_tables():
    conn = sqlite3.connect(DB_FILE)
    conn.execute("PRAGMA foreign_keys = ON")
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            pw_hash TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS categories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id),
            UNIQUE(user_id, name)
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS expenses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            category_id INTEGER NOT NULL,
            amount REAL NOT NULL CHECK(amount > 0),
            date TEXT NOT NULL,
            note TEXT DEFAULT '',
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (category_id) REFERENCES categories(id) ON DELETE RESTRICT
        )
    """)
    conn.commit()
    conn.close()


init_tables()


def make_pw_hash(pw: str) -> str:
    salt = secrets.token_hex(8)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 100_000).hex()
    return f"{salt}${h}"


def check_pw(pw: str, stored: str) -> bool:
    try:
        salt, h = stored.split("$", 1)
    except ValueError:
        return False
    calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 100_000).hex()
    return secrets.compare_digest(calc, h)


def make_token(user_id: int) -> str:
    payload = {
        "sub": str(user_id),
        "exp": datetime.now(timezone.utc) + timedelta(hours=12),
    }
    return jwt.encode(payload, SECRET, algorithm=ALGO)


def get_current_user(creds: Annotated[HTTPAuthorizationCredentials, Depends(security)]) -> int:
    try:
        data = jwt.decode(creds.credentials, SECRET, algorithms=[ALGO])
        return int(data["sub"])
    except Exception:
        raise HTTPException(status_code=401, detail="Bad or expired token")


class AuthIn(BaseModel):
    email: str = Field(min_length=3)
    password: str = Field(min_length=4)


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"


class CategoryIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)


class CategoryOut(BaseModel):
    id: int
    name: str


class ExpenseIn(BaseModel):
    amount: float = Field(gt=0)
    category_id: int = Field(gt=0)
    date: date
    note: str = ""


class ExpensePatch(BaseModel):
    amount: Optional[float] = Field(default=None, gt=0)
    category_id: Optional[int] = Field(default=None, gt=0)
    date: Optional[date] = None
    note: Optional[str] = None


class ExpenseOut(BaseModel):
    id: int
    amount: float
    category_id: int
    category_name: str
    date: str
    note: str


@app.post("/auth/register", status_code=201)
def register(body: AuthIn, conn: Annotated[sqlite3.Connection, Depends(get_db)]):
    email = body.email.strip().lower()
    exists = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    if exists:
        raise HTTPException(status_code=409, detail="Email already used")
    cur = conn.execute(
        "INSERT INTO users (email, pw_hash) VALUES (?, ?)",
        (email, make_pw_hash(body.password)),
    )
    return {"id": cur.lastrowid, "email": email}


@app.post("/auth/login", response_model=TokenOut)
def login(body: AuthIn, conn: Annotated[sqlite3.Connection, Depends(get_db)]):
    email = body.email.strip().lower()
    row = conn.execute("SELECT id, pw_hash FROM users WHERE email = ?", (email,)).fetchone()
    if not row or not check_pw(body.password, row["pw_hash"]):
        raise HTTPException(status_code=401, detail="Wrong email or password")
    return TokenOut(access_token=make_token(row["id"]))


@app.post("/categories", response_model=CategoryOut, status_code=201)
def create_cat(
    body: CategoryIn,
    user_id: Annotated[int, Depends(get_current_user)],
    conn: Annotated[sqlite3.Connection, Depends(get_db)],
):
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=422, detail="Empty category name")
    try:
        cur = conn.execute(
            "INSERT INTO categories (user_id, name) VALUES (?, ?)",
            (user_id, name),
        )
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Category already exists")
    return {"id": cur.lastrowid, "name": name}


@app.get("/categories", response_model=list[CategoryOut])
def get_cats(
    user_id: Annotated[int, Depends(get_current_user)],
    conn: Annotated[sqlite3.Connection, Depends(get_db)],
):
    rows = conn.execute(
        "SELECT id, name FROM categories WHERE user_id = ? ORDER BY id",
        (user_id,),
    ).fetchall()
    return [dict(r) for r in rows]


@app.delete("/categories/{cat_id}", status_code=204)
def delete_cat(
    cat_id: int,
    user_id: Annotated[int, Depends(get_current_user)],
    conn: Annotated[sqlite3.Connection, Depends(get_db)],
):
    cat = conn.execute(
        "SELECT id FROM categories WHERE id = ? AND user_id = ?",
        (cat_id, user_id),
    ).fetchone()
    if not cat:
        raise HTTPException(status_code=404, detail="Category not found")

    cnt = conn.execute(
        "SELECT COUNT(*) AS c FROM expenses WHERE category_id = ? AND user_id = ?",
        (cat_id, user_id),
    ).fetchone()["c"]
    if cnt > 0:
        raise HTTPException(status_code=409, detail="Category has expenses")

    conn.execute("DELETE FROM categories WHERE id = ? AND user_id = ?", (cat_id, user_id))
    return Response(status_code=204)


def _fetch_expense(conn: sqlite3.Connection, user_id: int, expense_id: int) -> dict:
    row = conn.execute(
        """
        SELECT e.id, e.amount, e.category_id, c.name AS category_name, e.date, e.note
        FROM expenses e
        JOIN categories c ON e.category_id = c.id
        WHERE e.id = ? AND e.user_id = ?
        """,
        (expense_id, user_id),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Expense not found")
    return dict(row)


@app.post("/expenses", response_model=ExpenseOut, status_code=201)
def add_expense(
    body: ExpenseIn,
    user_id: Annotated[int, Depends(get_current_user)],
    conn: Annotated[sqlite3.Connection, Depends(get_db)],
):
    cat = conn.execute(
        "SELECT id FROM categories WHERE id = ? AND user_id = ?",
        (body.category_id, user_id),
    ).fetchone()
    if not cat:
        raise HTTPException(status_code=404, detail="Category not found")

    cur = conn.execute(
        "INSERT INTO expenses (user_id, category_id, amount, date, note) VALUES (?, ?, ?, ?, ?)",
        (user_id, body.category_id, body.amount, body.date.isoformat(), body.note),
    )
    return _fetch_expense(conn, user_id, cur.lastrowid)


@app.get("/expenses", response_model=list[ExpenseOut])
def get_expenses(
    user_id: Annotated[int, Depends(get_current_user)],
    conn: Annotated[sqlite3.Connection, Depends(get_db)],
    category_id: Optional[int] = Query(default=None, gt=0),
    date_from: Optional[date] = None,
    date_to: Optional[date] = None,
    limit: int = Query(default=20, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    where = ["e.user_id = ?"]
    params: list = [user_id]
    if category_id is not None:
        where.append("e.category_id = ?")
        params.append(category_id)
    if date_from is not None:
        where.append("e.date >= ?")
        params.append(date_from.isoformat())
    if date_to is not None:
        where.append("e.date <= ?")
        params.append(date_to.isoformat())

    sql = f"""
        SELECT e.id, e.amount, e.category_id, c.name AS category_name, e.date, e.note
        FROM expenses e
        JOIN categories c ON e.category_id = c.id
        WHERE {" AND ".join(where)}
        ORDER BY e.date DESC, e.id DESC
        LIMIT ? OFFSET ?
    """
    params.extend([limit, offset])
    rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


@app.get("/expenses/export.csv")
def export_csv(
    user_id: Annotated[int, Depends(get_current_user)],
    conn: Annotated[sqlite3.Connection, Depends(get_db)],
    category_id: Optional[int] = Query(default=None, gt=0),
    date_from: Optional[date] = None,
    date_to: Optional[date] = None,
):
    where = ["e.user_id = ?"]
    params: list = [user_id]
    if category_id is not None:
        where.append("e.category_id = ?")
        params.append(category_id)
    if date_from is not None:
        where.append("e.date >= ?")
        params.append(date_from.isoformat())
    if date_to is not None:
        where.append("e.date <= ?")
        params.append(date_to.isoformat())

    rows = conn.execute(
        f"""
        SELECT e.id, e.date, c.name AS category, e.amount, e.note
        FROM expenses e
        JOIN categories c ON e.category_id = c.id
        WHERE {" AND ".join(where)}
        ORDER BY e.date DESC, e.id DESC
        """,
        params,
    ).fetchall()

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "date", "category", "amount", "note"])
    for r in rows:
        note_val = str(r["note"] or "")
        if note_val.startswith(("=", "+", "-", "@", "\t", "\r")):
            note_val = "'" + note_val
        w.writerow([r["id"], r["date"], r["category"], r["amount"], note_val])

    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=expenses.csv"},
    )


@app.get("/expenses/{expense_id}", response_model=ExpenseOut)
def get_one_expense(
    expense_id: int,
    user_id: Annotated[int, Depends(get_current_user)],
    conn: Annotated[sqlite3.Connection, Depends(get_db)],
):
    return _fetch_expense(conn, user_id, expense_id)


@app.patch("/expenses/{expense_id}", response_model=ExpenseOut)
def edit_expense(
    expense_id: int,
    body: ExpensePatch,
    user_id: Annotated[int, Depends(get_current_user)],
    conn: Annotated[sqlite3.Connection, Depends(get_db)],
):
    cur_item = _fetch_expense(conn, user_id, expense_id)
    amount = body.amount if body.amount is not None else cur_item["amount"]
    cat_id = body.category_id if body.category_id is not None else cur_item["category_id"]
    dt = body.date.isoformat() if body.date is not None else cur_item["date"]
    note = body.note if body.note is not None else cur_item["note"]

    cat = conn.execute(
        "SELECT id FROM categories WHERE id = ? AND user_id = ?",
        (cat_id, user_id),
    ).fetchone()
    if not cat:
        raise HTTPException(status_code=404, detail="Category not found")

    conn.execute(
        "UPDATE expenses SET amount = ?, category_id = ?, date = ?, note = ? WHERE id = ? AND user_id = ?",
        (amount, cat_id, dt, note, expense_id, user_id),
    )
    return _fetch_expense(conn, user_id, expense_id)


@app.delete("/expenses/{expense_id}", status_code=204)
def del_expense(
    expense_id: int,
    user_id: Annotated[int, Depends(get_current_user)],
    conn: Annotated[sqlite3.Connection, Depends(get_db)],
):
    _fetch_expense(conn, user_id, expense_id)
    conn.execute("DELETE FROM expenses WHERE id = ? AND user_id = ?", (expense_id, user_id))
    return Response(status_code=204)


@app.get("/summary")
def summary(
    user_id: Annotated[int, Depends(get_current_user)],
    conn: Annotated[sqlite3.Connection, Depends(get_db)],
    month: str = Query(pattern=r"^\d{4}-(0[1-9]|1[0-2])$"),
):
    like_val = f"{month}-%"

    by_cat = conn.execute(
        """
        SELECT c.id AS category_id, c.name AS category_name, SUM(e.amount) AS total
        FROM expenses e
        JOIN categories c ON e.category_id = c.id
        WHERE e.user_id = ? AND e.date LIKE ?
        GROUP BY c.id, c.name
        ORDER BY total DESC
        """,
        (user_id, like_val),
    ).fetchall()

    total_row = conn.execute(
        "SELECT COALESCE(SUM(amount), 0) AS total FROM expenses WHERE user_id = ? AND date LIKE ?",
        (user_id, like_val),
    ).fetchone()

    biggest = conn.execute(
        """
        SELECT e.id, e.amount, e.category_id, c.name AS category_name, e.date, e.note
        FROM expenses e
        JOIN categories c ON e.category_id = c.id
        WHERE e.user_id = ? AND e.date LIKE ?
        ORDER BY e.amount DESC
        LIMIT 1
        """,
        (user_id, like_val),
    ).fetchone()

    return {
        "month": month,
        "total_amount": round(float(total_row["total"]), 2),
        "by_category": [
            {
                "category_id": r["category_id"],
                "category_name": r["category_name"],
                "total_amount": round(float(r["total"]), 2),
            }
            for r in by_cat
        ],
        "largest_expense": dict(biggest) if biggest else None,
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)