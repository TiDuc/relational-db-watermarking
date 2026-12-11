import hashlib
import hmac


def check_key(key):
    if not key:
        raise ValueError("Chưa có secret key K: đặt biến môi trường WM_KEY")


def mark(pk, key, gamma, nu, xi):
    d = hmac.new(key.encode(), str(pk).encode(), hashlib.sha256).digest()
    h1, h2, h3, h4 = (int.from_bytes(d[k:k + 8], "big") for k in range(0, 32, 8))
    return h1 % gamma == 0, h2 % nu, h3 % xi, h4 % 2


def embed(rows, key, gamma, nu, xi):
    check_key(key)
    changed, omega = [], 0
    for pk, *values in rows:
        marked, i, j, x = mark(pk, key, gamma, nu, xi)
        if not marked:
            continue
        omega += 1
        new = values[i] | (1 << j) if x else values[i] & ~(1 << j)
        if new != values[i]:
            values[i] = new
            changed.append((pk, *values))
    return changed, omega


def threshold(omega, alpha):
    total = 2 ** omega
    tail, comb = 0, 1
    for k in range(omega, -1, -1):
        tail += comb
        if tail / total >= alpha:
            return k + 1
        comb = comb * k // (omega - k + 1)
    return 0


def detect(rows, key, gamma, nu, xi, alpha):
    check_key(key)
    omega = match = 0
    for pk, *values in rows:
        marked, i, j, x = mark(pk, key, gamma, nu, xi)
        if marked:
            omega += 1
            match += (values[i] >> j) & 1 == x
    tau = threshold(omega, alpha)
    return {"omega": omega, "match": match, "tau": tau,
            "match_ratio": match / omega if omega else 0,
            "detected": omega > 0 and match >= tau}
