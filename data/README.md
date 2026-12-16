# VDF parameters

`vdf_params.txt` holds the **public** parameters of the VDF, one per line:

1. `N`: the 2048-bit RSA modulus
2. `g`: the base element (2)
3. `T`: the time parameter of the standalone `src/vdf/eval.py` and `vrfy.py` scripts (10000); the
   servers read only `N` and `g` and choose `T` themselves

Nothing here is secret: the server sends `N` to every client it challenges. `src/vdf/gen.py`
simulates the trusted setup and does not save the prime factors of `N`.

The file is tracked because tests and calibration records pin its sha256. To experiment with other
parameters, write them elsewhere and pass them to the server:

```bash
python src/vdf/gen.py --output data/my_params.txt
python -m src.dos.detection_server --params-file data/my_params.txt
```

Keys never belong in this repository. The HMAC master key of the stateless mode is created locally
(see the main [README](../README.md#stateless-mode)), and `master.key` and `*.key` are git-ignored, as is
everything else in this directory.
