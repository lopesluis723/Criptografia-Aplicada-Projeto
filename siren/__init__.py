"""SIREN - Secure Incident Reporting Exchange Network.

Privacy-preserving platform for sharing security incident reports among a
federation of network operators (Applied Cryptography group project).

Package layout
--------------
crypto/    cryptographic primitives (EC group, ring signatures, hybrid
           encryption, blind RSA, timestamp tokens, PKI, key store)
protocol/  message formats, report schema, roster and member-side verification
net/       TLS HTTP transport and the flow-tracing hooks used by the monitor
services/  Federation Coordinator, Broker, TSA, Arbiter and Mix nodes
client/    member client library and command line interface
audit/     end-to-end scenario, attack simulations and security checks
console/   monitoring dashboard (flow trace, per-party view, audit results)
"""

__version__ = "1.0.0"
