# ForensiX Test Matrix

## Trusted System Binaries
| File | Expected Verdict | Actual | Pass |
|-----|------------------|--------|------|
| /bin/ls | BENIGN |  |  |
| /bin/bash | BENIGN |  |  |
| /usr/bin/sudo | BENIGN / MEDIUM |  |  |

## Modified / Suspicious
| File | Expected Verdict | Actual | Pass |
|-----|------------------|--------|------|
| ./ls_copy (stripped) | SUSPICIOUS |  |  |
| ./badbin (IOCs) | SUSPICIOUS |  |  |

## Non-ELF / Noise
| File | Expected Verdict | Actual | Pass |
|-----|------------------|--------|------|
| text file | BENIGN |  |  |
| random bytes | SUSPICIOUS |  |  |

# ForensiX Verdict Tests

| File Tested | Expected Verdict | Actual Verdict | Result |
|------------|------------------|----------------|--------|
| /bin/ls    | BENIGN           |                |        |
| ./ls_copy  | SUSPICIOUS       |                |        |
| ./badbin   | SUSPICIOUS       |                |        |
