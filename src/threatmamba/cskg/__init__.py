"""CSKG construction (owner: graph lead). Consumes TTPHit + IOC + IOCEdge, produces contracts.CSKG.

builder.build_cskg builds the TTP part (timeline, TTP nodes, their edges). IOC nodes and edges are not built yet,
and /api/analyze still returns cskg = null.
"""
