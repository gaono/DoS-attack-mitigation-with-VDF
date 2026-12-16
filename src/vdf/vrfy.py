# src/vdf/vrfy.py: Loads parameters and results from data/, verifies the VDF proof
#              using the vdf_wesolowski_library.

import argparse
import os
import sys

import wesolowski_library as vdf_lib
import _trace_config

# --- Configuration ---
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
PARAMS_FILE_PATH = os.path.join(PROJECT_ROOT, "data", "vdf_params.txt")
OUTPUT_FILE_PATH = os.path.join(PROJECT_ROOT, "data", "vdf_output.txt")

# --- Main Execution ---
def main():
    """Loads parameters and results, verifies the proof, and prints the outcome."""
    parser = argparse.ArgumentParser(
        description="Verify a VDF proof using the Wesolowski scheme."
    )
    parser.add_argument(
        "--vdf-trace-file", default=None,
        help="Path to a VDF research trace file. Falls back to VDF_TRACE_FILE env var."
    )
    parser.add_argument(
        "--params-file", type=str, default=None,
        help=f"Input parameter file. Default: {PARAMS_FILE_PATH}."
    )
    parser.add_argument(
        "--output-file", type=str, default=None,
        help=f"Input VDF output file. Default: {OUTPUT_FILE_PATH}."
    )
    args = parser.parse_args()
    _trace_config.configure_vdf_trace(trace_path=args.vdf_trace_file)

    params_path = args.params_file if args.params_file is not None else PARAMS_FILE_PATH
    output_file_path = args.output_file if args.output_file is not None else OUTPUT_FILE_PATH

    # Load public VDF parameters (N, g, T) from data/vdf_params.txt
    try:
        with open(params_path, "r") as f:
            N = int(f.readline().strip())
            g = int(f.readline().strip())
            T = int(f.readline().strip())
        print(f"Loaded parameters (N, g, T) from {params_path}")
    except FileNotFoundError:
        print(f"Error: {params_path} not found. Run gen.py first.")
        sys.exit(1)
    except (ValueError, IndexError):
        print(f"Error: {params_path} is corrupted or has incorrect format.")
        sys.exit(1)

    # Load VDF output (y) and proof (pi) from data/vdf_output.txt
    try:
        with open(output_file_path, "r") as f:
            y = int(f.readline().strip())
            pi = int(f.readline().strip())
        print(f"Loaded VDF output (y) and proof (pi) from {output_file_path}")
    except FileNotFoundError:
        print(f"Error: {output_file_path} not found. Run eval.py first.")
        sys.exit(1)
    except (ValueError, IndexError):
        print(f"Error: {output_file_path} is corrupted or has incorrect format.")
        sys.exit(1)

    # Perform the verification using the library function
    print("\n--- Starting VDF Verification ---")
    verification_result = vdf_lib.verify_wesolowski_proof(N, g, T, y, pi)

    print(f"\nFinal Verification Result: {'VALID' if verification_result else 'INVALID'}")

if __name__ == "__main__":
    main()
