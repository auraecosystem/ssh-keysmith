from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from ssh_key_manager import SSHKeyManager
from ssh_audit_module import run_audit

app = FastAPI(title="SSH Security Dashboard")
manager = SSHKeyManager()

template = """
<html>
<head>
<title>SSH Security Dashboard</title>
<style>
body { font-family: Arial; padding: 20px; }
h1 { color: #333; }
pre { background: #eee; padding: 10px; }
</style>
</head>
<body>
<h1>SSH Security Dashboard</h1>

<h2>Available Keys</h2>
<pre>{keys}</pre>

<h2>Audit Result</h2>
<pre>{audit}</pre>

</body>
</html>
"""

@app.get("/", response_class=HTMLResponse)
def dashboard(ip: str = None):
    keys = "\n".join(manager.list_keys())
    audit_result = "No audit run"
    if ip:
        audit_result = run_audit(ip)
    return template.format(keys=keys, audit=audit_result)
