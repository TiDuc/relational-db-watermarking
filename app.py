import secrets
import time
from contextlib import contextmanager

import pandas as pd
import pymysql
import streamlit as st

import attacks
from config import (ALPHA, ATTACKED_TABLE, ATTRIBUTES, COLUMNS, DB, GAMMA, NU, ORIGINAL_TABLE, PK,
                    SECRET_KEY, SEED, WATERMARKED_TABLE, XI)
from db import DatabaseBusy, connect, copy_table, count_rows, drop_tables, lock, read_rows, unlock, update_rows
from load_data import load
from watermark import detect, embed

ALPHAS = {0.1: "0,1", 0.05: "0,05", 0.01: "0,01", 0.001: "0,001", 1e-5: "10⁻⁵", 1e-10: "10⁻¹⁰"}
ATTACKS = {
    "deletion": ("Deletion", "Tỉ lệ tuple bị xóa", 1, 99, 50),
    "insertion": ("Insertion", "Số tuple chèn thêm, so với số tuple hiện có", 10, 200, 100),
    "alteration": ("Alteration", "Tỉ lệ tuple bị sửa", 1, 100, 50),
}
TABLES = {"Original": ORIGINAL_TABLE, "Watermarked": WATERMARKED_TABLE, "Attacked": ATTACKED_TABLE}
KEYS = ["Key đang dùng", "Key khác"]
VIEW_COLUMNS = [PK, *ATTRIBUTES, *(c for c in COLUMNS[1:] if c not in ATTRIBUTES)]
SHORT = {c: c.replace("horizontal_distance_to_", "h_dist_").replace("vertical_distance_to_", "v_dist_")
         for c in COLUMNS}

RESULTS = ("embed_result", "embedded", "detect", "attack")

CSS = """<style>
.block-container { padding-top: 2.5rem; max-width: 52rem; }
.facts { display: grid; grid-template-columns: max-content 1fr; gap: .4rem 2rem; margin: .5rem 0 .75rem;
         font-variant-numeric: tabular-nums; }
.facts dt { color: #5E6E67; }
.facts dd { margin: 0; font-weight: 500; }
.gauge { margin: .25rem 0 .75rem; font-variant-numeric: tabular-nums; }
.gauge-head { display: flex; justify-content: space-between; align-items: baseline; gap: 1rem; }
.gauge-verdict { font-weight: 600; white-space: nowrap; }
.gauge.yes .gauge-verdict { color: #2E6B4F; }
.gauge.no .gauge-verdict { color: #7A6F66; }
.gauge-track { position: relative; height: 10px; margin: 1.5rem 0 .55rem; border-radius: 5px; background: #DCE3DE; }
.gauge-fill { position: absolute; inset: 0 auto 0 0; border-radius: 5px; animation: gauge-fill .7s ease-out; }
.gauge.yes .gauge-fill { background: #2E6B4F; }
.gauge.no .gauge-fill { background: #A9B4AE; }
.gauge-tau { position: absolute; top: -5px; bottom: -5px; width: 2px; margin-left: -1px; background: #23332D; }
.gauge-tau span { position: absolute; bottom: calc(100% + 1px); left: 50%; transform: translateX(-50%);
                  font-size: .8rem; font-style: italic; }
.gauge-foot { color: #5E6E67; font-size: .875rem; }
@keyframes gauge-fill { from { width: 0; } }
@media (prefers-reduced-motion: reduce) { .gauge-fill { animation: none; } }
</style>"""


def num(value, digits=0):
    return f"{value:,.{digits}f}".replace(",", " ").replace(".", ",").replace(" ", ".")


def pct(ratio, digits=2):
    return f"{num(ratio * 100, digits)} %"


def facts(items):
    st.html('<dl class="facts">' + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in items) + "</dl>")


def gauge(name, r):
    tau_ratio = r["tau"] / r["omega"] if r["omega"] else 0
    verdict = "Watermark detected" if r["detected"] else "Not detected"
    st.html(
        f'<div class="gauge {"yes" if r["detected"] else "no"}">'
        f'<div class="gauge-head"><span>{name}</span><span class="gauge-verdict">{verdict}</span></div>'
        f'<div class="gauge-track" role="img" aria-label="Match ratio {pct(r["match_ratio"])}, '
        f'threshold {pct(tau_ratio)}">'
        f'<div class="gauge-fill" style="width:{r["match_ratio"] * 100:.3f}%"></div>'
        f'<div class="gauge-tau" style="left:{tau_ratio * 100:.3f}%"><span>τ</span></div></div>'
        f'<div class="gauge-foot">{num(r["match"])} trên {num(r["omega"])} bit match ({pct(r["match_ratio"])}). '
        f'Threshold τ = {num(r["tau"])} ({pct(tau_ratio)}).</div></div>')


@contextmanager
def working(message):
    with st.spinner(message):
        try:
            lock(conn, timeout=5)
        except DatabaseBusy:
            st.warning("Dữ liệu đang được một tab hoặc script khác dùng. Thử lại khi thao tác đó xong.")
            st.stop()
        try:
            yield
        finally:
            unlock(conn)


def saved(name, params):
    value = st.session_state.get(name)
    return value[1] if value and value[0] == params else None


def params_note():
    embedded = st.session_state.get("embedded")
    if embedded and embedded != (gamma, xi):
        st.warning(f"Watermarked table được embed với γ = {embedded[0]}, ξ = {embedded[1]}, khác tham số đang chọn.")


def table_frame(table):
    return pd.DataFrame(read_rows(conn, table, COLUMNS), columns=COLUMNS)[VIEW_COLUMNS]


def embed_changes():
    query = " UNION ALL ".join(
        f"SELECT o.{PK}, '{a}', o.{a}, w.{a} FROM {ORIGINAL_TABLE} o JOIN {WATERMARKED_TABLE} w USING ({PK}) "
        f"WHERE o.{a} <> w.{a}" for a in ATTRIBUTES)
    with conn.cursor() as cur:
        cur.execute(query + " ORDER BY 1")
        rows = cur.fetchall()
    return pd.DataFrame([(pk, SHORT[a], (o ^ w).bit_length() - 1, o, w, f"{o:013b}", f"{w:013b}")
                         for pk, a, o, w in rows],
                        columns=[PK, "attribute", "bit j", "original", "watermarked",
                                 "original (bin)", "watermarked (bin)"])


st.set_page_config(page_title="Thủy vân CSDL", layout="centered")
st.html(CSS)

if not SECRET_KEY:
    st.error("Chưa có secret key. Đặt biến môi trường WM_KEY (hoặc ghi vào .env) rồi chạy lại.")
    st.code('$env:WM_KEY = "khoa-bi-mat"\nstreamlit run app.py', language="powershell")
    st.stop()

if not DB["user"] or not DB["password"]:
    st.error("Chưa cấu hình MySQL. Tạo tệp .env từ .env.example rồi chạy lại.")
    st.stop()

try:
    conn = connect()
except pymysql.err.OperationalError:
    st.error(f"Không kết nối được MySQL tại {DB['host']}:{DB['port']}. Chạy `docker compose up -d` rồi tải lại trang.")
    st.stop()

for name in ("tab", "db_view", "only_changed", "det_table", "det_key"):
    if name in st.session_state:
        st.session_state[name] = st.session_state[name]

with st.sidebar:
    st.header("Parameters")
    gamma = st.number_input("Marking interval γ", 1, 10_000, GAMMA)
    st.number_input("Number of attributes ν", value=NU, disabled=True)
    xi = st.number_input("Least significant bits ξ", 1, 8, XI)
    alpha = st.select_slider("Significance level α", list(ALPHAS), ALPHA, format_func=ALPHAS.get)

    st.header("Data")
    col_load, col_reset = st.columns(2)
    load_clicked = col_load.button("Load data", width="stretch",
                                   help="Nạp lại original table từ Forest Cover Type, xóa watermarked và attacked table.")
    reset_clicked = col_reset.button("Reset", width="stretch",
                                     help="Xóa watermarked và attacked table, giữ original table.")
    if load_clicked or reset_clicked:
        with working("Đang load data…" if load_clicked else "Đang reset…"):
            if load_clicked:
                load(conn)
            else:
                drop_tables(conn, WATERMARKED_TABLE, ATTACKED_TABLE)
        for name in RESULTS:
            st.session_state.pop(name, None)
        st.rerun()

sizes = {t: count_rows(conn, t) for t in TABLES.values()}

st.title("Thủy vân CSDL quan hệ")
if sizes[ORIGINAL_TABLE] is None:
    st.warning("Chưa có dữ liệu. Bấm Load data ở thanh bên.")
    st.stop()

tab_db, tab_embed, tab_detect, tab_attack = st.tabs(["Database", "Embedding", "Detection", "Attacks"],
                                                    key="tab", on_change="rerun")
no_watermark = "Chưa embed watermark."

if tab_db.open:
    with tab_db:
        available = [name for name, table in TABLES.items() if sizes[table] is not None]
        if st.session_state.get("db_view") not in available:
            st.session_state.db_view = "Original"
        view = st.segmented_control("Bảng", available, required=True, key="db_view",
                                    format_func=lambda name: f"{name} ({num(sizes[TABLES[name]])} tuple)")
        shown = st.session_state.get("db_shown", False)
        if st.button("Hide database" if shown else "Show database", type="secondary" if shown else "primary"):
            st.session_state.db_shown = not shown
            st.rerun()
        if shown:
            if view == "Watermarked" and st.toggle("Chỉ hiện các giá trị bị embed thay đổi", key="only_changed"):
                st.dataframe(embed_changes(), hide_index=True, height=440)
            else:
                st.dataframe(table_frame(TABLES[view]), hide_index=True, height=440, column_config=SHORT)

if tab_embed.open:
    with tab_embed:
        if st.button("Embed watermark", type="primary"):
            with working("Đang embed…"):
                start = time.perf_counter()
                drop_tables(conn, ATTACKED_TABLE)
                copy_table(conn, ORIGINAL_TABLE, WATERMARKED_TABLE)
                rows = read_rows(conn, WATERMARKED_TABLE)
                changed, omega = embed(rows, SECRET_KEY, gamma, NU, xi)
                update_rows(conn, WATERMARKED_TABLE, changed)
                elapsed = time.perf_counter() - start
            for name in RESULTS:
                st.session_state.pop(name, None)
            st.session_state.embedded = (gamma, xi)
            st.session_state.det_table = "Watermarked"
            st.session_state.embed_result = [
                ("Tổng số tuple", num(len(rows))),
                ("Marked tuples ω", f"{num(omega)} ({pct(omega / len(rows))})"),
                ("Tuples bị thay đổi", num(len(changed))),
                ("Thời gian embed", f"{num(elapsed, 2)} giây"),
            ]
            st.rerun()
        if result := st.session_state.get("embed_result"):
            facts(result)

if tab_detect.open:
    with tab_detect:
        available = [name for name, table in TABLES.items() if sizes[table] is not None]
        if st.session_state.get("det_table") not in available:
            st.session_state.det_table = "Watermarked" if "Watermarked" in available else "Original"
        if st.session_state.get("det_key") not in KEYS:
            st.session_state.det_key = KEYS[0]
        view = st.segmented_control("Bảng", available, required=True, key="det_table")
        key_choice = st.segmented_control("Key", KEYS, required=True, key="det_key")
        if view != "Original":
            params_note()
        selection = (gamma, xi, alpha, view, key_choice)
        if st.button("Detect", type="primary"):
            with working("Đang detect…"):
                key = SECRET_KEY if key_choice == KEYS[0] else secrets.token_hex(16)
                st.session_state.detect = selection, detect(read_rows(conn, TABLES[view]), key, gamma, NU, xi, alpha)
        if result := saved("detect", selection):
            gauge(f"{view}, {key_choice.lower()}", result)

if tab_attack.open:
    with tab_attack:
        if sizes[WATERMARKED_TABLE] is None:
            st.info(no_watermark)
        else:
            attack = st.segmented_control("Kiểu attack", list(ATTACKS), default="deletion", required=True,
                                          format_func=lambda k: ATTACKS[k][0])
            label, slider_label, low, high, default = ATTACKS[attack]
            ratio = st.slider(slider_label, low, high, default, format="%d %%", key=f"ratio_{attack}")
            if st.button("Attack", type="primary"):
                with working("Đang attack…"):
                    copy_table(conn, WATERMARKED_TABLE, ATTACKED_TABLE)
                    if attack == "deletion":
                        attacks.deletion(conn, ATTACKED_TABLE, ratio / 100, SEED)
                    elif attack == "insertion":
                        attacks.insertion(conn, ATTACKED_TABLE, ratio / 100, SEED)
                    else:
                        attacks.alteration(conn, ATTACKED_TABLE, ratio / 100, xi, SEED)
                st.session_state.attack = f"{label} {ratio} %"
                st.session_state.det_table = "Attacked"
                st.session_state.pop("detect", None)
                st.rerun()
            if sizes[ATTACKED_TABLE] is None:
                st.info("Chưa attack.")
            else:
                last = st.session_state.get("attack")
                st.success(f"Đã attack: {last}." if last else "Đã attack.")
