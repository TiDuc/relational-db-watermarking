import pymysql

from config import ATTRIBUTES, COLUMNS, DB, PK

LOCK_NAME = "wm-lab"


class DatabaseBusy(Exception):
    pass


def connect():
    if not DB["user"] or not DB["password"]:
        raise RuntimeError("Chưa cấu hình MySQL: tạo tệp .env từ .env.example")
    return pymysql.connect(**DB, autocommit=True)


def lock(conn, timeout=600):
    with conn.cursor() as cur:
        cur.execute("SELECT GET_LOCK(%s, %s)", (LOCK_NAME, timeout))
        if cur.fetchone()[0] != 1:
            raise DatabaseBusy


def unlock(conn):
    with conn.cursor() as cur:
        cur.execute("SELECT RELEASE_LOCK(%s)", (LOCK_NAME,))


def count_rows(conn, table):
    with conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM information_schema.tables "
                    "WHERE table_schema = DATABASE() AND table_name = %s", (table,))
        if not cur.fetchone()[0]:
            return None
        cur.execute(f"SELECT COUNT(*) FROM {table}")
        return cur.fetchone()[0]


def create_table(conn, table):
    numeric = "".join(f"{c} SMALLINT NOT NULL, " for c in COLUMNS[1:-1])
    with conn.cursor() as cur:
        cur.execute(f"DROP TABLE IF EXISTS {table}")
        cur.execute(f"CREATE TABLE {table} ({PK} INT PRIMARY KEY, {numeric}cover_type TINYINT NOT NULL)")


def insert_rows(conn, table, rows, batch=10_000):
    sql = f"INSERT INTO {table} VALUES ({', '.join(['%s'] * len(COLUMNS))})"
    with conn.cursor() as cur:
        for i in range(0, len(rows), batch):
            cur.executemany(sql, rows[i:i + batch])


def drop_tables(conn, *tables):
    with conn.cursor() as cur:
        cur.execute(f"DROP TABLE IF EXISTS {', '.join(tables)}")


def copy_table(conn, source, target):
    with conn.cursor() as cur:
        cur.execute(f"DROP TABLE IF EXISTS {target}")
        cur.execute(f"CREATE TABLE {target} LIKE {source}")
        cur.execute(f"INSERT INTO {target} SELECT * FROM {source}")


def read_rows(conn, table, columns=(PK, *ATTRIBUTES)):
    sql = f"SELECT {', '.join(columns)} FROM {table} ORDER BY {PK}"
    with conn.cursor() as cur:
        cur.execute(sql)
        return cur.fetchall()


def update_rows(conn, table, rows):
    if not rows:
        return
    cols = ", ".join(f"{a} INT" for a in ATTRIBUTES)
    sets = ", ".join(f"t.{a} = u.{a}" for a in ATTRIBUTES)
    with conn.cursor() as cur:
        cur.execute("DROP TEMPORARY TABLE IF EXISTS tmp_update")
        cur.execute(f"CREATE TEMPORARY TABLE tmp_update ({PK} INT PRIMARY KEY, {cols})")
        cur.executemany(f"INSERT INTO tmp_update VALUES ({', '.join(['%s'] * (len(ATTRIBUTES) + 1))})", rows)
        cur.execute(f"UPDATE {table} t JOIN tmp_update u USING ({PK}) SET {sets}")
        cur.execute("DROP TEMPORARY TABLE tmp_update")
