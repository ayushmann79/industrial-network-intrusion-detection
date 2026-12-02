
# Architecture and deployment notes
Data flow: passive packet capture -> JSON normalization -> authenticated FastAPI ingestion -> device inventory and rule evaluation -> SQLite persistence -> React dashboard polling.

For an authorised production environment, use a network TAP or SPAN/mirror port. Do not place this educational sensor inline. Host-only VirtualBox networking is recommended for the lab.
