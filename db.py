"""Permanent storage for VAMBLS.

When DATABASE_URL is set, everything is stored in that PostgreSQL database, so accounts and data survive Render
spin-downs, restarts and redeploys. The rest of the app is written for sqlite3, so this module offers the same
small interface on top of psycopg. Without DATABASE_URL the app uses a local SQLite file as before.
"""
import re
import sqlite3
import threading

SERIAL_ID_TABLES = ("users", "assets", "catalog_models")   # tables whose new id is read through .lastrowid
_UPSERT = {
    "companies": ("id", ("name", "category", "description", "rating", "image")),
    "settings": ("key", ("value",)),
}
_pool = None
_pool_lock = threading.Lock()


def translate(sql: str) -> str:
    """SQLite SQL -> PostgreSQL SQL (only the constructs this app uses)."""
    s = sql.strip().rstrip(";")
    suffix = ""
    m = re.match(r"INSERT OR REPLACE INTO (\w+)\s*(\([^)]*\))?", s, re.I)
    if m:
        table = m.group(1)
        key, cols = _UPSERT[table]
        columns = m.group(2) or "(" + ", ".join((key, *cols)) + ")"
        s = f"INSERT INTO {table} {columns}" + s[m.end():]
        suffix = f" ON CONFLICT ({key}) DO UPDATE SET " + ", ".join(f"{c}=excluded.{c}" for c in cols)
    elif re.match(r"INSERT OR IGNORE\b", s, re.I):
        s = re.sub(r"^INSERT OR IGNORE\b", "INSERT", s, flags=re.I)
        suffix = " ON CONFLICT DO NOTHING"
    s = re.sub(r"INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY", s, flags=re.I)
    s = re.sub(r"\bREAL\b", "DOUBLE PRECISION", s)   # REAL in PostgreSQL is too coarse for timestamps
    s = re.sub(r"([\w.]+)\s*=\s*\?\s+COLLATE NOCASE", r"LOWER(\1)=LOWER(?)", s)
    s = re.sub(r"([\w.]+)\s+COLLATE NOCASE", r"LOWER(\1)", s)
    s = re.sub(r"\bIFNULL\(", "COALESCE(", s)
    s = s.replace("MIN(?, MAX(0, ", "LEAST(?, GREATEST(0, ")
    s = re.sub(r"\bsqlite_master\b",
               "(SELECT 'table' AS type, tablename::text AS name FROM pg_tables WHERE schemaname=current_schema()) AS sqlite_master", s)
    return s + suffix


class Row:
    """Behaves like sqlite3.Row: row[0], row['name'], row.keys(), dict(row), unpacking."""
    __slots__ = ("_names", "_values")

    def __init__(self, names, values):
        self._names, self._values = names, values

    def __getitem__(self, key):
        return self._values[key] if isinstance(key, (int, slice)) else self._values[self._names.index(key)]

    def keys(self):
        return list(self._names)

    def __iter__(self):
        return iter(self._values)

    def __len__(self):
        return len(self._values)


def _row_factory(cursor):
    names = [d.name for d in cursor.description] if cursor.description else []
    return lambda values: Row(names, tuple(values))


class Result:
    def __init__(self, rows=(), rowcount=-1, lastrowid=None):
        self._rows, self._i = list(rows), 0
        self.rowcount, self.lastrowid = rowcount, lastrowid

    def fetchone(self):
        if self._i >= len(self._rows):
            return None
        self._i += 1
        return self._rows[self._i - 1]

    def fetchall(self):
        out, self._i = self._rows[self._i:], len(self._rows)
        return out

    def __iter__(self):
        return iter(self.fetchall())


def _get_pool(url: str):
    global _pool
    with _pool_lock:
        if _pool is None:
            from psycopg_pool import ConnectionPool
            _pool = ConnectionPool(
                url, min_size=1, max_size=20, timeout=30, max_idle=240, open=True,
                check=ConnectionPool.check_connection,   # replaces connections the database closed while idle
                kwargs={"autocommit": True, "prepare_threshold": None, "row_factory": _row_factory},
            )
    return _pool


class PgConnection:
    """One pooled connection. Like sqlite3, a transaction starts at the first write and lasts until commit()."""

    def __init__(self, url: str):
        self._pool = _get_pool(url)
        self._conn = self._pool.getconn()
        self._in_tx = False
        self.total_changes = 0

    def cursor(self):
        return self

    def execute(self, sql: str, params=()):
        head = sql.lstrip().split(None, 1)[0].upper()
        if head == "PRAGMA":
            return self._pragma(sql)
        import psycopg
        q = translate(sql)
        is_write = head in ("INSERT", "UPDATE", "DELETE")
        wants_id = False
        if head == "INSERT":
            t = re.match(r"INSERT INTO (\w+)", q)
            wants_id = bool(t and t.group(1) in SERIAL_ID_TABLES)
            if wants_id:
                q += " RETURNING id"
        args = tuple(params)
        if args:
            q = q.replace("%", "%%").replace("?", "%s")
        if is_write:
            self._begin()
        savepoint = self._in_tx and head == "ALTER"
        try:
            if savepoint:
                self._conn.execute("SAVEPOINT ddl")
            cur = self._conn.execute(q, args or None)
            rows = cur.fetchall() if cur.description else []
            if savepoint:
                self._conn.execute("RELEASE SAVEPOINT ddl")
        except psycopg.errors.DuplicateColumn as e:
            if savepoint:
                self._conn.execute("ROLLBACK TO SAVEPOINT ddl")
            raise sqlite3.OperationalError(f"duplicate column: {e}") from e
        except psycopg.IntegrityError as e:
            raise sqlite3.IntegrityError(str(e)) from e
        if is_write:
            self.total_changes += max(cur.rowcount, 0)
        lastrowid = rows[0][0] if wants_id and rows else None
        return Result([] if wants_id else rows, cur.rowcount, lastrowid)

    def executemany(self, sql: str, seq):
        seq = [tuple(p) for p in seq]
        if not seq:
            return Result(rowcount=0)
        q = translate(sql).replace("%", "%%").replace("?", "%s")
        self._begin()
        cur = self._conn.cursor()
        cur.executemany(q, seq)
        self.total_changes += max(cur.rowcount, 0)
        return Result(rowcount=cur.rowcount)

    def executescript(self, script: str):
        script = re.sub(r"--[^\n]*", "", script)
        for statement in script.split(";"):
            if statement.strip():
                self.execute(statement)
        return Result()

    def _pragma(self, sql: str):
        m = re.match(r"\s*PRAGMA table_info\((\w+)\)", sql, re.I)
        if m:
            cur = self._conn.execute(
                "SELECT ordinal_position-1, column_name::text, data_type::text, CASE WHEN is_nullable='NO' THEN 1 ELSE 0 END, "
                "column_default::text, 0 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=%s "
                "ORDER BY ordinal_position", (m.group(1),))
            return Result(cur.fetchall())
        m = re.match(r"\s*PRAGMA user_version\s*(?:=\s*(\d+))?", sql, re.I)
        if m:
            self._conn.execute("CREATE TABLE IF NOT EXISTS schema_version (v INTEGER NOT NULL)")
            row = self._conn.execute("SELECT v FROM schema_version").fetchone()
            if m.group(1) is None:
                return Result([Row(["user_version"], (row[0] if row else 0,))])
            self._begin()
            self._conn.execute("DELETE FROM schema_version")
            self._conn.execute("INSERT INTO schema_version (v) VALUES (%s)", (int(m.group(1)),))
        return Result()

    def _begin(self):
        if not self._in_tx:
            self._conn.execute("BEGIN")
            self._in_tx = True

    def commit(self):
        if self._in_tx:
            self._in_tx = False
            self._conn.execute("COMMIT")

    def rollback(self):
        if self._in_tx:
            self._in_tx = False
            self._conn.execute("ROLLBACK")

    def close(self):
        if self._conn is None:
            return
        try:
            self.rollback()
        finally:
            self._pool.putconn(self._conn)
            self._conn = None