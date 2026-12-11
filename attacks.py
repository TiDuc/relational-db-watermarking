import random

from config import COLUMNS
from db import insert_rows, read_rows, update_rows


def deletion(conn, table, ratio, seed):
    with conn.cursor() as cur:
        cur.execute(f"SELECT COUNT(*) FROM {table}")
        n = int(cur.fetchone()[0] * ratio)
        cur.execute(f"DELETE FROM {table} ORDER BY RAND(%s) LIMIT %s", (seed, n))


def insertion(conn, table, ratio, seed):
    rng = random.Random(seed)
    rows = read_rows(conn, table, COLUMNS)
    next_pk = rows[-1][0] + 1
    fake = [(next_pk + k, *(rng.choice(rows)[c] for c in range(1, len(COLUMNS))))
            for k in range(int(len(rows) * ratio))]
    insert_rows(conn, table, fake)


def alteration(conn, table, ratio, bits, seed):
    rng = random.Random(seed)
    rows = read_rows(conn, table)
    mask = (1 << bits) - 1
    altered = [(pk, *((v & ~mask) | rng.getrandbits(bits) for v in values))
               for pk, *values in rng.sample(rows, int(len(rows) * ratio))]
    update_rows(conn, table, altered)
