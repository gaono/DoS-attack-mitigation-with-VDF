# src/vdf/gen.py: Generates and saves VDF public parameters (N, g, T)
#             using the vdf_wesolowski_library.
#             Simulates obtaining N from a trusted setup.


import argparse
import os
import sys

import wesolowski_library as vdf_lib
import _trace_config

# --- Configuration ---
DEFAULT_MODULUS_BITS = 2048
DEFAULT_TIME_PARAMETER = 10000  # standalone eval/vrfy T; unrelated to server's adaptive difficulty
MAX_KEYGEN_ATTEMPTS = 100

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
PARAMS_FILE_PATH = os.path.join(PROJECT_ROOT, "data", "vdf_params.txt")
DATA_DIR = os.path.dirname(PARAMS_FILE_PATH)


# --- Main Execution ---
def main():
    """
    Simulates obtaining N from a trusted setup, generates other VDF
    parameters (g, T) using the library, and saves public parameters to data/.
    """
    parser = argparse.ArgumentParser(
        description="Generate and save VDF public parameters (N, g, T)."
    )
    parser.add_argument(
        "--vdf-trace-file", default=None,
        help="Path to a VDF research trace file. Falls back to VDF_TRACE_FILE env var."
    )
    parser.add_argument(
        "--bits", type=int, default=DEFAULT_MODULUS_BITS,
        help=f"RSA modulus bit length. Default: {DEFAULT_MODULUS_BITS}."
    )
    parser.add_argument(
        "--output", type=str, default=None,
        help=f"Output file path. Default: {PARAMS_FILE_PATH}."
    )
    args = parser.parse_args()
    _trace_config.configure_vdf_trace(trace_path=args.vdf_trace_file)

    MODULUS_BITS = args.bits
    TIME_PARAMETER = DEFAULT_TIME_PARAMETER

    print("--- Simulating Trusted Setup: Generating Modulus N ---")
    prime_len = MODULUS_BITS // 2
    for attempt in range(1, MAX_KEYGEN_ATTEMPTS + 1):
        N = vdf_lib.generate_rsa_modulus_for_setup(prime_len)
        if N.bit_length() == MODULUS_BITS:
            break
    else:
        print(f"Error: failed to generate an exactly {MODULUS_BITS}-bit modulus "
              f"after {MAX_KEYGEN_ATTEMPTS} attempts.")
        sys.exit(1)
    print(f"Obtained {N.bit_length()}-bit modulus N (attempt {attempt}): {N}")

    print("\n--- Generating Remaining VDF Parameters (g, T) ---")
    # Step 2: Generate the remaining parameters using the obtained N via the library.
    N_out, g, T = vdf_lib.generate_vdf_parameters(N, TIME_PARAMETER)

    print("\nFinal VDF Parameters:")
    print(f"  N (Modulus): {N_out}")
    print(f"  g (Base Element): {g}")
    print(f"  T (Time Parameter): {T}")

    output_path = args.output if args.output is not None else PARAMS_FILE_PATH
    output_dir = os.path.dirname(output_path)

    # Ensure the output directory exists
    try:
        os.makedirs(output_dir, exist_ok=True)
        print(f"Ensured output directory exists: {output_dir}")
    except OSError as e:
        print(f"\nError creating output directory {output_dir}: {e}")
        sys.exit(1)

    # Save the public parameters (N, g, T) to the output file
    try:
        with open(output_path, "w") as f:
            f.write(f"{N_out}\n")
            f.write(f"{g}\n")
            f.write(f"{T}\n")
        print(f"\nPublic VDF parameters (N, g, T) saved to {output_path}")
        print("NOTE: N was generated simulating a trusted setup; factors are not saved.")
    except IOError as e:
        print(f"\nError saving parameters to {output_path}: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
