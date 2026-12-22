# Test vectors

| File | Source | Licence |
|---|---|---|
| `peerlink-v2-golden.json` | AutoDeskflow `docs/protocol/v2/peerlink-v2-golden.json`, copied unchanged; made by its `gen_golden_v2.py` (noiseprotocol, hashlib, hmac) from `peerlink/docs/peer-transfer-v2.md`. Exceptions: the `focus` section (extension G, unreleased) and the `pinOffer` section (the `kIntentPin` offer intent, unreleased) are LiveTrans's own, spliced in after `gesture`/`focus` respectively with the same formatting, each pending AutoDeskflow's independent match from its own text alone; everything else in the file is still the AutoDeskflow copy | MIT, Deskflow Developers |
| `peer-transfer-v1-golden.json` | AutoDeskflow `docs/protocol/peer-transfer-v1-golden.json`, copied unchanged; made by its `gen_golden_v1.py` from its `peer-transfer-v1.md`. Only `discovery.decode` is used here, for its format rules | MIT, Deskflow Developers |
| `peerlink_v2_golden.txt` | the `noise` section of the file above, converted by `extract_vectors.py golden` | MIT, Deskflow Developers |

When AutoDeskflow regenerates its file, copy it again byte for byte and rerun the converter;
the commit that brought it in names the AutoDeskflow commit it came from.
