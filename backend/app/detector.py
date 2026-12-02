
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from . import config
class Detector:
    def __init__(self):
        self.ports = defaultdict(deque)
        self.rates = defaultdict(deque)
    def evaluate(self, e, trusted):
        now = e["timestamp"]
        if now.tzinfo is None: now = now.replace(tzinfo=timezone.utc)
        src, dst, port = e["source_ip"], e.get("destination_ip"), e.get("destination_port")
        details = e.get("details") or {}
        found = []
        if not trusted:
            found.append(("OT-001","UNKNOWN_DEVICE","MEDIUM",f"Untrusted source device {src} observed."))
        if port is not None:
            q = self.ports[(src,dst)]
            q.append((now,int(port)))
            while q and q[0][0] < now-timedelta(seconds=config.PORT_SCAN_WINDOW_SECONDS): q.popleft()
            count = len({p for _,p in q})
            if count >= config.PORT_SCAN_THRESHOLD:
                found.append(("OT-002","PORT_SCAN","HIGH",f"{src} contacted {count} unique ports on {dst} within the scan window."))
        if port in config.OT_PORTS and config.ALLOWED_MODBUS_SOURCES and src not in config.ALLOWED_MODBUS_SOURCES:
            found.append(("OT-003","OT_ACCESS_POLICY","HIGH",f"Unapproved source {src} contacted OT port {port}."))
        fc = details.get("modbus_function_code")
        if fc is not None and int(fc) in {5,6,15,16} and src not in config.ALLOWED_MODBUS_SOURCES:
            found.append(("OT-004","MODBUS_WRITE_POLICY","CRITICAL",f"Unapproved Modbus write function {fc} from {src}."))
        q = self.rates[src]; q.append(now)
        while q and q[0] < now-timedelta(seconds=1): q.popleft()
        if len(q) > config.TRAFFIC_THRESHOLD_PPS:
            found.append(("OT-005","TRAFFIC_BURST","MEDIUM",f"Event rate from {src} exceeded configured threshold."))
        return found
detector = Detector()
