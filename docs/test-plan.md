
# Test plan
1. Start API and dashboard; verify `/api/health`.
2. Load synthetic demo events; expect port-scan and Modbus policy alerts.
3. Send an event from a new source IP; expect UNKNOWN_DEVICE.
4. Mark a device trusted; repeat event; verify unknown-device alert no longer appears.
5. Update an alert to INVESTIGATING and RESOLVED.
6. Start passive sensor in isolated lab; generate ordinary authorised traffic and verify metadata ingestion.
Record actual results, timestamps, build commit, and false positives here.
