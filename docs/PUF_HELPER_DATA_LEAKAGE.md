# Simulated PUF helper-data leakage

Author attribution: Sasha Toth reference architecture.

**Simulation only.** The PUF is a synthetic bit source. These numbers are not silicon measurements.

## What the helper data reveals

The current extractor uses a code-offset construction:

- codeword length n = 3,968 bits
- secret length k = 128 bits
- repetition factor 31
- raw pool before selection: 32,768 bits

For a code-offset helper word, the public helper data costs at most n − k bits of entropy. Here n − k = 3,840. If the source had a full 3,968 bits of entropy, at most 128 bits would remain. That bound is about the construction, not a measured entropy of a real SRAM PUF.

The first version also published a 64-bit key-check value. That check leaked additional information about the derived key and has been removed. The enrollment record now carries a public von Neumann selection map instead of a key check.

## Bias leakage in the repetition-only design

If raw PUF bits are biased, a repetition block leaks the secret bit through the block weight. The analysis in `results/puf_leakage_analysis.json` estimates mutual information between one secret bit and the weight of its repetition block, and the majority-guess success rate.

| Raw P(1) | Old repetition-only MI (bits) | Old guess rate | Debiased P(1) | Debiased MI (bits) | Debiased guess rate |
|---|---:|---:|---:|---:|---:|
| 0.50 | 0.0000 | 0.4991 | 0.4992 | 0.0021 | 0.4977 |
| 0.55 | 0.1954 | 0.7130 | 0.5000 | 0.0014 | 0.5004 |
| 0.60 | 0.5654 | 0.8704 | 0.4992 | 0.0028 | 0.4939 |
| 0.65 | 0.8393 | 0.9588 | 0.4997 | 0.0015 | 0.4979 |
| 0.70 | 0.9609 | 0.9899 | 0.5005 | 0.0032 | 0.4998 |
| 0.75 | 0.9943 | 0.9990 | 0.4997 | 0.0022 | 0.5008 |

The debiased mutual-information figures are empirical and include sampling noise around zero. They are not a proof of zero leakage.

## Improvement made

Enrollment now applies von Neumann debiasing: consecutive raw bits are kept only when they differ, and the kept bit is the first of the pair. The selection map is public. Reconstruction reapplies that map. The selected bits are then used in the repetition-31 code-offset extractor, and the key is derived with HKDF-SHA-256.

On this independent-bit model, debiasing brings the selected bits close to unbiased even when the raw source is biased, which removes the large block-weight leak of the repetition-only design.

## Limits

- The model assumes independent bits. Real SRAM PUFs have spatial correlation, which this analysis does not model.
- The selection map reveals which raw positions were used. That is acceptable only if those positions do not themselves reveal the secret. Correlation could change that.
- A decoder reliability margin is a reconstruction heuristic. It is not a cryptographic check of the key. At a simulated bit-error rate of 0.30, some wrong reconstructions passed the margin check. The verifier's later authentication check remains the decision that accepts or rejects a credential.
- No real PUF has been measured across temperature, voltage, or aging.

Reproduce the analysis with:

```bash
python3 tools/puf_leakage_analysis.py
```
