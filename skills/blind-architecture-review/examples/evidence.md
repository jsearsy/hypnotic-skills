# Queue v1 | second pass

Synthetic pseudocode for the entire handler, one invocation per delivery. Each successful database commit survives restart. Acknowledged deliveries leave the queue. A partial receipt can remain on disk. Broker identity guarantees and dashboard caching are unspecified.

```text
01 on_delivery(id):
02   db.begin()
03   db.increment(counter)
04   db.commit()
05   receipts.append(id + newline)
06   broker.ack(id)
```

Amend the frozen predictions. Cite line numbers. Distinguish the post-commit crash from a crash before commit. Defend the existing design under its strongest plausible assumptions, then propose the smallest testable change. State what remains unknowable.
