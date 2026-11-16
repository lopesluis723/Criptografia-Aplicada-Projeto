"""End-to-end security audit.

``python -m siren audit`` builds a fresh federation in a temporary
directory, runs a complete scenario (enrollment, reports, corroborations,
an offline member, a false report, a dispute, a revocation) and then a set
of attacks, and checks every security requirement with concrete evidence:

  harness   - starts the services, enrolls members, waits for propagation
  attacks   - forged / replayed / tampered / framing messages
  leakscan  - scans everything the servers stored or logged for plaintext
  wiretap   - TCP proxy that captures the raw bytes on the wire
  checks    - the scenario and the requirement-by-requirement checks
"""
