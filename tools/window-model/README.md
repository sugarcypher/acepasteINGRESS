# Window encoder model (dev-time tooling, experimental)

Builds the optional model behind sentence-window scoring (see docs/EXP-WINDOW-ENCODER.md). Python is used only here,
at build time; nothing Python runs inside Ingress.

```
pip install -r tools/window-model/requirements.txt          # CPU torch is enough
export INGRESS_DATA_DIR=/path/to/ingress-data/out WINDOW_WORK=/path/to/work
python tools/window-model/build_data.py [--clean-licence]   # tune halves only; --clean-licence drops XSum carriers
# put microsoft/deberta-v3-xsmall (MIT) in $WINDOW_WORK/base-xsmall
python tools/window-model/train.py                           # ~35 min on 2 CPU cores, resumable
python tools/window-model/export.py                          # model/model-int8.onnx, tokenizer.json, emb-mean.json
```

Then put `window-meta.json` (embedding mean + thresholds; the one here was chosen on dev half A for model sha256
45a95421793e589283397e7e6233ab3beca97c54f987275ade6b6bee179f4492; rebuild its `embMean` from your emb-mean.json if you
retrain) beside the model and configure the encoder as usual (`INGRESS_ENCODER_MODEL`, `INGRESS_ENCODER_SHA256`,
`INGRESS_ENCODER_MODE`). A retrained model needs its thresholds re-chosen.

`evalwin.mjs`, `devdump.mjs` and `devsim.py` are the measurement scripts used for the numbers in the doc; they point
at the author's local data paths (the bench dev split helpers from exp/layer-a-r3's work notes).
