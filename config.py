import os

from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))

DB = dict(host="127.0.0.1", port=3307, user=os.getenv("MYSQL_USER"), password=os.getenv("MYSQL_PASSWORD"),
          database="wm-lab", charset="utf8mb4")

DATA_URL = "https://archive.ics.uci.edu/ml/machine-learning-databases/covtype/covtype.data.gz"
DATA_FILE = os.path.join(BASE_DIR, "data", "covtype.data.gz")
NUM_ROWS = 100_000
SEED = 2026

PK = "id"
COLUMNS = [PK, "elevation", "aspect", "slope",
           "horizontal_distance_to_hydrology", "vertical_distance_to_hydrology",
           "horizontal_distance_to_roadways", "hillshade_9am", "hillshade_noon",
           "hillshade_3pm", "horizontal_distance_to_fire_points", "cover_type"]
ATTRIBUTES = ["elevation", "horizontal_distance_to_hydrology",
              "horizontal_distance_to_roadways", "horizontal_distance_to_fire_points"]

ORIGINAL_TABLE = "covtype_original"
WATERMARKED_TABLE = "covtype_watermarked"
ATTACKED_TABLE = "covtype_attacked"

SECRET_KEY = os.getenv("WM_KEY")
GAMMA = 10
NU = len(ATTRIBUTES)
XI = 2
ALPHA = 0.01
