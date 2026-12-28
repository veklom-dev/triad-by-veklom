# `triad-sdk` (Python SDK)

Zero-dependency Python 3.10+ SDK for Triad by Veklom (`triadd` and Node server).

## Usage

```python
import os
from triad_sdk import TriadClient

client = TriadClient("http://127.0.0.1:4000")
client.auth_login("operator-1", os.environ["TRIAD_OPERATOR_PASSCODE"])
print(client.seked_evaluate(e=5, r=1, c=8, d=5, s=8))
print(client.acquire_lock("vault_shard_01", ttl_ms=3000))
```
