These first ML-KEM-1024 vectors are extracted from the NIST ACVP-Server public sample sets for ML-KEM FIPS 203 (`keyGen` and `encapDecap`). Each binary file stores the documented test inputs or expected outputs concatenated in the order used by its unit test. The complete JSON sample sets are available at:

- https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-KEM-keyGen-FIPS203
- https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-KEM-encapDecap-FIPS203

These vectors are for informal implementation checking and do not constitute NIST validation.

The `mldsa87-*` files are individual ML-DSA-87 FIPS 204 ACVP sample cases from the NIST ACVP-Server public sample sets for `keyGen` and `sigGen`. They were extracted as binary test inputs and expected outputs; the signing case is deterministic and uses an empty context. The source set is available at:

- https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-DSA-keyGen-FIPS204
- https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-DSA-sigGen-FIPS204

These are informal implementation checks, not NIST validation.
