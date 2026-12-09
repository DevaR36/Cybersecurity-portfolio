# Synthetic fixtures

All JSONL files are fabricated by `scripts/generate_demo.py`. They use RFC 5737 documentation IP ranges, synthetic signature names and a fictional date. They are not historical logs or actual Suricata output. The aggregate counts intentionally mirror the capstone's reported alert totals to illustrate regression validation. Regenerate with `python scripts/generate_demo.py` (overwrites the three synthetic fixture files only).
