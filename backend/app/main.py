
import json, hmac
from datetime import datetime, timezone, timedelta
from fastapi import FastAPI, Depends, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy import desc
from .database import Base, engine, get_db
from .models import Device, Event, Alert
from .detector import detector
from . import config
Base.metadata.create_all(bind=engine)
app=FastAPI(title="OT Sentinel API",version="1.0.0")
app.add_middleware(CORSMiddleware,allow_origins=["http://localhost:5173","http://127.0.0.1:5173"],allow_methods=["*"],allow_headers=["*"])
class EventIn(BaseModel):
    timestamp: datetime=Field(default_factory=lambda:datetime.now(timezone.utc))
    source_ip: str
    destination_ip: str|None=None
    source_port: int|None=Field(default=None,ge=0,le=65535)
    destination_port: int|None=Field(default=None,ge=0,le=65535)
    protocol: str="OTHER"
    details: dict=Field(default_factory=dict)
    mac: str|None=None
def auth(key):
    if config.API_KEY and not hmac.compare_digest(key or "",config.API_KEY): raise HTTPException(401,"Invalid API key")
@app.get("/api/health")
def health(): return {"status":"ok","service":"ot-sentinel"}
@app.get("/api/stats")
def stats(db:Session=Depends(get_db)):
    return {"device_count":db.query(Device).count(),"alert_count":db.query(Alert).count(),"open_alerts":db.query(Alert).filter_by(status="OPEN").count(),"critical_alerts":db.query(Alert).filter_by(severity="CRITICAL").count(),"event_count":db.query(Event).count()}
@app.get("/api/devices")
def devices(db:Session=Depends(get_db)): return db.query(Device).order_by(desc(Device.last_seen)).all()
@app.get("/api/alerts")
def alerts(limit:int=Query(100,ge=1,le=500),severity:str|None=None,db:Session=Depends(get_db)):
    q=db.query(Alert)
    if severity: q=q.filter(Alert.severity==severity.upper())
    return q.order_by(desc(Alert.timestamp)).limit(limit).all()
@app.patch("/api/alerts/{alert_id}/status")
def update_alert(alert_id:int,status:str,db:Session=Depends(get_db)):
    if status.upper() not in {"OPEN","INVESTIGATING","RESOLVED"}: raise HTTPException(400,"Invalid status")
    a=db.get(Alert,alert_id)
    if not a: raise HTTPException(404,"Alert not found")
    a.status=status.upper(); db.commit(); return {"id":a.id,"status":a.status}
@app.patch("/api/devices/{device_id}/trust")
def trust_device(device_id:int,trusted:bool,db:Session=Depends(get_db)):
    d=db.get(Device,device_id)
    if not d: raise HTTPException(404,"Device not found")
    d.trusted=trusted; db.commit(); return {"id":d.id,"trusted":d.trusted}
@app.get("/api/events")
def events(limit:int=Query(100,ge=1,le=500),db:Session=Depends(get_db)):
    return db.query(Event).order_by(desc(Event.timestamp)).limit(limit).all()
@app.post("/api/events")
def ingest(e:EventIn,db:Session=Depends(get_db),x_api_key:str|None=Header(default=None)):
    auth(x_api_key)
    ts=e.timestamp.replace(tzinfo=None)
    d=db.query(Device).filter_by(ip=e.source_ip).first()
    if not d: d=Device(ip=e.source_ip,mac=e.mac,trusted=False); db.add(d); db.flush()
    else:
        d.last_seen=ts
        if e.mac: d.mac=e.mac
    ev=Event(timestamp=ts,source_ip=e.source_ip,destination_ip=e.destination_ip,source_port=e.source_port,destination_port=e.destination_port,protocol=e.protocol.upper(),details=json.dumps(e.details))
    db.add(ev)
    detections=detector.evaluate({**e.model_dump(),"timestamp":e.timestamp},d.trusted)
    created=[]
    for rule,kind,severity,description in detections:
        recent=db.query(Alert).filter(Alert.rule_id==rule,Alert.source_ip==e.source_ip,Alert.timestamp>=ts-timedelta(seconds=30)).first()
        if not recent:
            a=Alert(timestamp=ts,rule_id=rule,event_type=kind,severity=severity,source_ip=e.source_ip,destination_ip=e.destination_ip,description=description,details=json.dumps(e.details))
            db.add(a); created.append({"rule_id":rule,"event_type":kind,"severity":severity})
    db.commit()
    return {"accepted":True,"event_id":ev.id,"alerts_created":len(created),"alerts":created}
@app.post("/api/demo/seed")
def seed(db:Session=Depends(get_db)):
    import requests
    # Use the same ingestion path with synthetic metadata only.
    samples=[EventIn(source_ip="192.168.56.20",destination_ip="192.168.56.1",destination_port=p,protocol="TCP") for p in range(2000,2012)]
    samples.append(EventIn(source_ip="192.168.56.30",destination_ip="192.168.56.10",destination_port=1502,protocol="TCP",details={"modbus_function_code":6}))
    result=[]
    for e in samples:
        ts=e.timestamp.replace(tzinfo=None); d=db.query(Device).filter_by(ip=e.source_ip).first()
        if not d: d=Device(ip=e.source_ip,trusted=False); db.add(d); db.flush()
        db.add(Event(timestamp=ts,source_ip=e.source_ip,destination_ip=e.destination_ip,destination_port=e.destination_port,protocol=e.protocol,details=json.dumps(e.details)))
        for rule,kind,sev,desc in detector.evaluate({**e.model_dump()},d.trusted):
            db.add(Alert(timestamp=ts,rule_id=rule,event_type=kind,severity=sev,source_ip=e.source_ip,destination_ip=e.destination_ip,description=desc,details=json.dumps(e.details)))
        result.append(e.source_ip)
    db.commit(); return {"synthetic_events_submitted":len(result)}
