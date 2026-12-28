# Queue v1 | first pass

One worker receives messages from a durable queue. A message requests a counter increment. A dashboard reads the committed counter, initially zero. The worker also maintains a local receipt file. Recovery should preserve one increment per logical request. No implementation excerpt is available yet.

Predict the possible counter values, outstanding messages and trustworthy evidence for your assigned cases. Identify assumptions you need to distinguish the outcomes. Give a nearby control and a falsifier for each.

- **restart**. X and Y arrive. X is acknowledged. The worker stops after applying Y, before acknowledging it. The broker offers Y again after restart.
- **duplicate**. The worker receives X twice with the same payload and identifier. Compare with two distinct identifiers.
- **torn-write**. Power fails after a counter commit. Only the first half of the final receipt is readable. Estimate retry work and explain what can be recovered.

Return your predictions and stop.
