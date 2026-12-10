# VulnLens evaluation

Corpus: **51 files** (29 vulnerable, 22 clean), **30 labelled issues**.
Matching: same CWE within ±2 lines. A finding dismissed by the AI counts as a miss, not a false positive.

| Mode | TP | FP | FN | Precision | Recall | F1 | FP on clean | Clean files with FP | ms/file | requests |
|---|---|---|---|---|---|---|---|---|---|---|
| rules | 22 | 2 | 8 | 91.7% | 73.3% | 81.5% | 2 | 2 | 0 | 0 |
| byok | 22 | 0 | 8 | 100.0% | 73.3% | 84.6% | 0 | 0 | 3245 | 23 |
| byok-deep | 28 | 4 | 2 | 87.5% | 93.3% | 90.3% | 1 | 1 | 7331 | 77 |

## rules

Provider: none

| CWE | TP | FP | FN | Recall |
|---|---|---|---|---|
| CWE-22 | 3 | 1 | 3 | 50.0% |
| CWE-327 | 3 | 1 | 1 | 75.0% |
| CWE-502 | 3 | 0 | 0 | 100.0% |
| CWE-78 | 4 | 0 | 0 | 100.0% |
| CWE-798 | 5 | 0 | 2 | 71.4% |
| CWE-89 | 4 | 0 | 2 | 66.7% |

**Missed:**
- `h01_sqli_multiline.py:11` CWE-89
- `h02_path_interprocedural.py:11` CWE-22
- `h03_secret_concat.py:1` CWE-798
- `h04_sqli_orm_extra.py:2` CWE-89
- `h06_secret_base64.py:3` CWE-798
- `h07_crypto_alias.py:7` CWE-327
- `h08_path_alias.py:8` CWE-22
- `v21_path_realpath_no_prefix.py:6` CWE-22

**False positives:**
- `h09_clean_whitelist.py:10` CWE-22 (clean file, rules)
- `h10_clean_md5_dedup.py:5` CWE-327 (clean file, rules)

## byok

Provider: OpenAI-compatible · gemini-3.5-flash-lite

| CWE | TP | FP | FN | Recall |
|---|---|---|---|---|
| CWE-22 | 3 | 0 | 3 | 50.0% |
| CWE-327 | 3 | 0 | 1 | 75.0% |
| CWE-502 | 3 | 0 | 0 | 100.0% |
| CWE-78 | 4 | 0 | 0 | 100.0% |
| CWE-798 | 5 | 0 | 2 | 71.4% |
| CWE-89 | 4 | 0 | 2 | 66.7% |

**Missed:**
- `h01_sqli_multiline.py:11` CWE-89
- `h02_path_interprocedural.py:11` CWE-22
- `h03_secret_concat.py:1` CWE-798
- `h04_sqli_orm_extra.py:2` CWE-89
- `h06_secret_base64.py:3` CWE-798
- `h07_crypto_alias.py:7` CWE-327
- `h08_path_alias.py:8` CWE-22
- `v21_path_realpath_no_prefix.py:6` CWE-22

**Dismissed by AI as false positives:**
- `h09_clean_whitelist.py:10` CWE-22
- `h10_clean_md5_dedup.py:5` CWE-327

## byok-deep

Provider: OpenAI-compatible · gemini-3.5-flash-lite

| CWE | TP | FP | FN | Recall |
|---|---|---|---|---|
| CWE-22 | 5 | 1 | 1 | 83.3% |
| CWE-327 | 4 | 0 | 0 | 100.0% |
| CWE-502 | 3 | 0 | 0 | 100.0% |
| CWE-78 | 4 | 1 | 0 | 100.0% |
| CWE-798 | 7 | 1 | 0 | 100.0% |
| CWE-89 | 5 | 1 | 1 | 83.3% |

**Missed:**
- `h01_sqli_multiline.py:11` CWE-89
- `h02_path_interprocedural.py:11` CWE-22

**False positives:**
- `c14_secret_placeholder.py:1` CWE-798 (clean file, ai)
- `h01_sqli_multiline.py:7` CWE-89 (vulnerable file, ai)
- `h02_path_interprocedural.py:6` CWE-22 (vulnerable file, ai)
- `h05_cmdi_helper.py:9` CWE-78 (vulnerable file, ai)

**Dismissed by AI as false positives:**
- `h09_clean_whitelist.py:10` CWE-22
- `h10_clean_md5_dedup.py:5` CWE-327

