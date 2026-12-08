"""Cyber threat actor attribution (CTA), ThreatMAMBA paper section III-B: GAT + MAMBA + contrastive learning.

  prepare.py   per D2 report: timeline vectors (Eq. 6), accepted TTP hits and their Eq. 4 vectors, IOC vectors
  graph.py     builds the CSKG tensors from a prepared record, and the time cuts / concatenations of Eq. 7-8
  model.py     the CTA model, Eq. 9-17 (and Eq. 21-23 for explanations)
  train.py     training (Eq. 18-20), evaluation (Table VII/VIII metrics, Eq. 24-26) and ablations
"""
