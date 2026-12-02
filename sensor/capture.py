
import argparse,os
from datetime import datetime,timezone
import requests
from dotenv import load_dotenv
from scapy.all import sniff,IP,TCP,UDP,ICMP,Ether
load_dotenv()
def normalize(pkt):
    if IP not in pkt: return None
    ip=pkt[IP]; proto="OTHER"; sport=dport=None
    if TCP in pkt: proto,sport,dport="TCP",int(pkt[TCP].sport),int(pkt[TCP].dport)
    elif UDP in pkt: proto,sport,dport="UDP",int(pkt[UDP].sport),int(pkt[UDP].dport)
    elif ICMP in pkt: proto="ICMP"
    return {"timestamp":datetime.now(timezone.utc).isoformat(),"source_ip":ip.src,"destination_ip":ip.dst,"source_port":sport,"destination_port":dport,"protocol":proto,"mac":pkt[Ether].src if Ether in pkt else None,"details":{"packet_length":len(pkt),"ttl":int(ip.ttl)}}
def main():
    p=argparse.ArgumentParser(); p.add_argument("--interface",default=os.getenv("SENSOR_INTERFACE")); p.add_argument("--api",default=os.getenv("SENSOR_API_URL","http://127.0.0.1:8000")); p.add_argument("--dry-run",action="store_true"); a=p.parse_args()
    if not a.interface: p.error("Provide --interface")
    key=os.getenv("SENSOR_API_KEY",""); headers={"X-API-Key":key} if key else {}
    print(f"Passive capture on {a.interface}; API {a.api}")
    def handle(pkt):
        e=normalize(pkt)
        if not e:return
        if a.dry_run: print(e); return
        try:
            r=requests.post(a.api.rstrip("/")+"/api/events",json=e,headers=headers,timeout=3); r.raise_for_status()
        except requests.RequestException as ex: print("[WARN]",ex)
    sniff(iface=a.interface,prn=handle,store=False)
if __name__=="__main__": main()
