
import os
from dotenv import load_dotenv
load_dotenv()
DB_PATH = os.getenv("OT_SENTINEL_DB", "./ot_sentinel.db")
PORT_SCAN_THRESHOLD = int(os.getenv("PORT_SCAN_THRESHOLD", "10"))
PORT_SCAN_WINDOW_SECONDS = int(os.getenv("PORT_SCAN_WINDOW_SECONDS", "60"))
TRAFFIC_THRESHOLD_PPS = int(os.getenv("TRAFFIC_THRESHOLD_PPS", "40"))
ALLOWED_MODBUS_SOURCES = {v.strip() for v in os.getenv("ALLOWED_MODBUS_SOURCES", "").split(",") if v.strip()}
API_KEY = os.getenv("API_KEY", "")
OT_PORTS = {502, 1502, 47808}
