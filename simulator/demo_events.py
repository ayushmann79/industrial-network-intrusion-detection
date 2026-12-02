
import argparse,requests,time
from datetime import datetime,timezone
def main():
    p=argparse.ArgumentParser(); p.add_argument("--api",default="http://127.0.0.1:8000"); a=p.parse_args()
    # Synthetic metadata only; no packets or scans are sent.
    for port in range(2000,2012):
        e={"timestamp":datetime.now(timezone.utc).isoformat(),"source_ip":"192.168.56.20","destination_ip":"192.168.56.1","source_port":43000,"destination_port":port,"protocol":"TCP","details":{"demo":True}}
        print(requests.post(a.api+"/api/events",json=e,timeout=5).json()); time.sleep(.05)
    e={"timestamp":datetime.now(timezone.utc).isoformat(),"source_ip":"192.168.56.30","destination_ip":"192.168.56.10","destination_port":1502,"protocol":"TCP","details":{"demo":True,"modbus_function_code":6}}
    print(requests.post(a.api+"/api/events",json=e,timeout=5).json())
if __name__=="__main__":main()
