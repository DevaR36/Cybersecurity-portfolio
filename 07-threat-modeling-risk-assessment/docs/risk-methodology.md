# Qualitative risk method

1. Set boundaries, assets and ownership assumptions. Model data flows and trust crossings.
2. Use STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege) to ask structured threat questions. Map applicable adversary behavior to ATT&CK only with a stated confidence and evidence scope.
3. Assign likelihood and impact from 1 to 5 using documented rationale. Score = likelihood × impact. This project preserves Task 25's thresholds: Low 1–4, Medium 5–9, High 10–14, Critical 15–25. These are task-specific categories, not universal standards.
4. Rank high-priority scenarios, assign mitigation actions, owners and review dates in an operational register. The demo records owner and treatment state, not deadlines.
5. Reassess after implementation, collect evidence and verify effectiveness. Target scores in this demonstration are hypothetical estimates conditional on implementation, not actual residual scores. The utility intentionally never fills the verified residual field.

## Evidence distinctions
- Hypothetical: plausible modeled scenario, not an observed compromise.
- Separate illustration: a network example external to the modeled environment; does not validate an attack against it.
- Verification requires evidence beyond syntactically valid ATT&CK identifiers, score calculations or a mitigation reference.

The synthetic demo recreates the historical aggregate distribution, not the exact historical per-scenario workbook or mitigations. Its target assumptions are invented for software demonstration.
