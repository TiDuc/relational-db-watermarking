import gzip
import os
import random
import urllib.request

from config import ATTACKED_TABLE, DATA_FILE, DATA_URL, NUM_ROWS, ORIGINAL_TABLE, SEED, WATERMARKED_TABLE
from db import connect, create_table, drop_tables, insert_rows, lock


def load(conn):
    if not os.path.exists(DATA_FILE):
        os.makedirs(os.path.dirname(DATA_FILE), exist_ok=True)
        urllib.request.urlretrieve(DATA_URL, DATA_FILE)

    with gzip.open(DATA_FILE, "rt") as f:
        rows = []
        for pk, line in enumerate(f, start=1):
            values = [int(v) for v in line.split(",")]
            rows.append((pk, *values[:10], values[-1]))
    random.Random(SEED).shuffle(rows)
    rows = sorted(rows[:NUM_ROWS])

    drop_tables(conn, WATERMARKED_TABLE, ATTACKED_TABLE)
    create_table(conn, ORIGINAL_TABLE)
    insert_rows(conn, ORIGINAL_TABLE, rows)
    return len(rows)


if __name__ == "__main__":
    conn = connect()
    lock(conn)
    print(f"Đã nạp {ORIGINAL_TABLE}: {load(conn)} tuple")
    conn.close()
