"""Infrastructure services (all honest-but-curious):

fc       Federation Coordinator - enrollment, revocation, signed rosters,
         blind admission tokens
broker   publish/subscribe broker - append-only, time-stamped log of opaque
         envelopes; store-and-forward for offline members
tsa      Time-Stamp Authority - linked time-stamp tokens and beacons
arbiter  Federation Arbiter - dispute resolution (opens disputed reports only)
mix      mix nodes - anonymous submission channel (layered encryption,
         batching, shuffling, fixed-size packets)
"""
