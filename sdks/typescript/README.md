# `@veklom/triad-sdk` (TypeScript / JavaScript SDK)

Zero-dependency ESM TypeScript client for the Triad Platform (`triadd` Go daemon and Node server).

## Usage

```ts
import { TriadClient } from '@veklom/triad-sdk';

const client = new TriadClient({ baseUrl: 'http://127.0.0.1:4000' });
await client.authLogin('operator-1', process.env.TRIAD_OPERATOR_PASSCODE!);

const step = await client.telemetryStep({
  dtSec: 0.016,
  nodes: [{ nodeId: 'uav-01', pReal: [0.5, 0.2, 0.1], timestampMs: Date.now() }],
});

const lease = await client.acquireLock({ resourceId: 'vault_shard_01', ttlMs: 3000 });
const seked = await client.sekedEvaluate({ e: 5, r: 1, c: 8, d: 5, s: 8 });
```
