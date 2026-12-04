# data/ — manifests, traces, labels, models

Everything in `data/` is gitignored EXCEPT this README and `data/manifests/`.

## Manifest rule

If you can't regenerate the label set from the manifest, you don't have a
dataset — you have a file. Every dataset entering `data/` gets a manifest row
in `manifests/<name>.json`:

```json
{
  "name": "bitcoin-traces-f1-mt-time",
  "url": "https://... (source of the input, or 'generated' for replayed data)",
  "sha256": "...",
  "retrieval_date": "2026-12-04",
  "license": "CC0 / MIT / public-domain (state it)",
  "spec_hash": "64-hex blake3 of the Spec used",
  "contract_version": "0.1.0",
  "provenance": "replay | wild | synthetic",
  "rows": 1000000,
  "notes": "any caveats"
}
```

## Split discipline (from the plan, non-negotiable)

* **replay** rows: definitional ground truth, ~10^8 scale — TRAINING.
* **wild** rows: chain evidence (BigQuery etc.), high precision, ~10^3–10^5 —
  VALIDATION only.
* **synthetic** rows (F4): flagged `observed: false`.
* Never mix provenance classes in one split. Every row carries its provenance
  flag through training.

## Layout

* `traces/<spec_hash>/` — parquet partitions of trace batches
* `labels/` — labelled datasets (joined on (spec_hash, env_hash, window_tag))
* `models/<name>/<sha256>/` — `model.onnx` + `model_card.json`
  (Rust refuses to load a model whose onnx blake3 mismatches the card)
