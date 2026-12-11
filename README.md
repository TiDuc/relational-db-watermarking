# Relational Database Watermarking on MySQL (Agrawal-Kiernan)

An implementation of the Agrawal-Kiernan watermarking scheme for relational databases, written in Python on top of MySQL. The owner embeds a secret watermark into the least significant bits of a few numeric attributes. The change is small enough that the data stays usable, and the owner can later prove ownership with the secret key, even after the table has been partly deleted, padded with fake tuples or altered.

The project comes with a Streamlit interface for loading data, embedding, running attacks, detecting the watermark and browsing the tables. It runs entirely on the local machine.

## How it works

For each tuple with primary key P, the program computes HMAC-SHA256(K, P) with the owner's secret key K and splits the 32-byte digest into four 64-bit integers h1, h2, h3, h4:

- the tuple is marked when `h1 mod γ = 0`
- the marked attribute is `A_i` with `i = h2 mod ν`
- the marked bit is bit `j = h3 mod ξ`
- that bit is set to `x = h4 mod 2`

Embedding sets bit j of A_i to x in every marked tuple, so each value changes by at most 2^(ξ-1). Detection is blind: it needs only the suspect table, K and the parameters. It recomputes the marks, counts the ω marked tuples and how many of their bits match x, and compares the match count with a threshold τ. τ is the smallest count that a table without the watermark (where each bit matches with probability 1/2) reaches with probability below α.

## Dataset

[Forest Cover Type](https://archive.ics.uci.edu/dataset/31/covertype) from the UCI Machine Learning Repository (581,012 rows). The program keeps the 10 numeric attributes and the cover type label, uses the row number as the primary key `id`, and samples 100,000 rows with a fixed seed (2026). The file is downloaded automatically on the first load.

The watermark is embedded into four attributes (ν = 4): `elevation`, `horizontal_distance_to_hydrology`, `horizontal_distance_to_roadways` and `horizontal_distance_to_fire_points`.

## Project structure

| File | Purpose |
|---|---|
| `config.py` | MySQL connection (read from `.env`), table names, embedded attributes, default parameters |
| `db.py` | Connection, named lock, create/copy/read/bulk-update tables |
| `watermark.py` | The algorithm: `mark`, `embed`, `threshold`, `detect` |
| `attacks.py` | Attacks: `deletion`, `insertion`, `alteration` |
| `load_data.py` | Downloads the dataset and loads 100,000 random tuples into `covtype_original` |
| `app.py` | Streamlit interface: Database, Embedding, Detection, Attacks |

Tables in the `wm-lab` database:

| Table | Content |
|---|---|
| `covtype_original` | Original data, kept by the owner |
| `covtype_watermarked` | Copy of the original with the watermark embedded, the version that gets published |
| `covtype_attacked` | Copy of the watermarked table after one attack |

## Parameters

| Symbol | Meaning | Default |
|---|---|---|
| K | Secret key | `WM_KEY` environment variable |
| γ | On average one tuple in γ is marked | 10 |
| ν | Number of embedded attributes | 4 (fixed) |
| ξ | Number of least significant bits that may change | 2 |
| α | Significance level of detection | 0.01 |

Detection must use the same K, γ, ν and ξ as embedding.

## Getting started

Requirements: Docker and Python 3.11.

The MySQL passwords and the secret key are not stored in the code. Copy `.env.example` to `.env` and fill in `MYSQL_ROOT_PASSWORD`, `MYSQL_USER`, `MYSQL_PASSWORD` and `WM_KEY` (`.env` is ignored by git).

```powershell
copy .env.example .env
docker compose up -d
pip install -r requirements.txt
streamlit run app.py
```

Then press **Load data** in the sidebar to load the 100,000 tuples.

MySQL listens only on `127.0.0.1:3307` and the interface only on `http://localhost:8501`. MySQL creates the account from `.env` on the first start of the container only; to change the password later, run `docker compose down -v` (this deletes all MySQL data) and start it again.

## Interface

- **Database**: browse the original, watermarked and attacked tables, or list only the values changed by embedding.
- **Embedding**: copy the original table and embed the watermark with the current γ and ξ.
- **Detection**: choose a table and either the current key or a random other key, then run detection.
- **Attacks**: run deletion, insertion or alteration on a copy of the watermarked table.
