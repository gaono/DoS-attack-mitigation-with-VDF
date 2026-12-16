"""Single source of truth for VDF difficulty (T) growth-model mathematics.

T is a Wesolowski time parameter: the number of sequential modular squarings
the client must perform (a dimensionless iteration count, not seconds).
``escalation`` is the per-source escalation index supplied by
``ConnectionState.check_rate()`` (requests over threshold, decayed;
dimensionless).

This module owns the growth *formulas* only. Mode-specific policy stays with
the selectors: the stateful adaptive base (``_current_base_t``) and its
adjustment thresholds are stateful policy, supplied here purely as explicit
arguments; the stateless min/max difficulty envelope is stateless
configuration, supplied the same way.

Parameter roles (see the plan, docs/plans/t_growth_refactoring_plan_v3.md):
    scale_t             multiplicative scale of linear/exponential/logarithmic
                        (stateful binds _initial_base_t; stateless binds
                        min_difficulty_t)
    step_base_t         step-model multiplier base (stateful: _current_base_t;
                        stateless: min_difficulty_t)
    logistic_floor_t    logistic in-model floor (stateful: _current_base_t;
                        stateless: min_difficulty_t)
    logistic_ceiling_t  logistic sigmoid ceiling L (stateful:
                        MAX_TIME_PARAMETER; stateless: max_difficulty_t)

The private per-model helpers receive only the roles they use, so a model
body cannot consume an irrelevant role. Correct caller-to-role binding is
protected by the explicit keyword names, spy-based caller-binding tests, and
the golden-fixture equivalence suite -- not claimed to be structurally
impossible.

The formulas below are verbatim extractions of the pre-refactor selector
model bodies (stateful src/vdf_selector/vdf_selector.py:183-221, stateless
src/vdf_selector/stateless_vdf_selector.py:325-350 at the tag
``thesis-t-growth-refactor-baseline``): operation order, int() truncation
points, the logistic OverflowError fallback, and the logistic in-model floor
are preserved exactly. ``compute_raw_t`` is *raw*: it applies only the
selected model formula -- no zero-escalation policy (linear at 0 returns 0),
no clamping, no randomness, no side effects.

The difficulty-envelope constants (DEFAULT_INITIAL_BASE_T,
MAX_TIME_PARAMETER) deliberately do NOT live here yet: they remain
authoritative in the stateful selector module until the dedicated relocation
step (plan step R15), so that no constant ever has two authoritative
definitions.
"""

import math
import random

from src.vdf_selector.constants import UINT32_MAX

# --- Shared difficulty envelope (authoritative here since R15) ---
# The base difficulty (in squarings) both modes start from, and the absolute
# ceiling on any issued T. The stateful selector re-exports both for
# compatibility; the server wires them into the stateless selector as
# min/max difficulty.
DEFAULT_INITIAL_BASE_T = 5000
MAX_TIME_PARAMETER = DEFAULT_INITIAL_BASE_T * 1_000

# --- Growth-model tunables (previously unnamed inline literals) ---
LOGISTIC_K = 1.0            # logistic steepness k (was inline in both selectors)
LOGISTIC_X0 = 10            # logistic midpoint x0 (was inline in both selectors)
LOGARITHMIC_MULTIPLIER = 10  # T = scale * 10 * ln(escalation) (was inline)
STEP_THRESHOLD_LOW = 10     # escalation < 10 -> first step tier
STEP_THRESHOLD_HIGH = 30    # escalation < 30 -> second step tier
STEP_MULTIPLIERS = (4, 16, 64)  # tier multipliers applied to step_base_t

SUPPORTED_GROWTH_MODELS = frozenset({
    "linear", "exponential", "step", "logarithmic", "logistic", "constant",
})

# The single source of truth for every default growth-model selection site:
# StatefulVDFSelector.__init__, StatelessVDFSelector.__init__, and the
# --growth-model CLI default all reference this symbol (M11, approved). No
# default-selection site may repeat the literal.
DEFAULT_GROWTH_MODEL = "logistic"


# --- Input validation (canonical D6 contract) ---

def _validate_escalation(escalation):
    """Canonical escalation validation (approved D6 contract, mirroring the
    pre-refactor stateless checks at stateless_vdf_selector.py:355-364):

      * bool                -> TypeError (rejected before the int check)
      * non-integer value   -> TypeError
      * int < 0             -> ValueError (never reaches the D1 zero policy)
      * int == 0            -> accepted (D1 zero-policy handling follows later)
      * 1 .. UINT32_MAX     -> accepted (model evaluation)
      * int > UINT32_MAX    -> ValueError

    Validation is a distinct pipeline stage that runs before any policy,
    dispatch, clamping, or randomness.
    """
    if isinstance(escalation, bool) or not isinstance(escalation, int):
        raise TypeError(
            f"escalation must be int, not {type(escalation).__name__}"
        )
    if escalation < 0:
        raise ValueError(f"escalation must be >= 0, got {escalation}")
    if escalation > UINT32_MAX:
        raise ValueError(
            f"escalation must be <= {UINT32_MAX}, got {escalation}"
        )


# --- Private per-model helpers (each receives only the roles it uses) ---

def _linear_t(escalation, *, scale_t):
    """T = escalation * scale_t. Verbatim: vdf_selector.py:185 /
    stateless_vdf_selector.py:326."""
    return escalation * scale_t


def _exponential_t(escalation, *, scale_t):
    """T = scale_t * escalation**2. Verbatim: vdf_selector.py:189 /
    stateless_vdf_selector.py:328."""
    return scale_t * (escalation ** 2)


def _step_t(escalation, *, step_base_t):
    """Discrete tiers at escalation thresholds 10 and 30. Verbatim:
    vdf_selector.py:193-198 / stateless_vdf_selector.py:330-335."""
    if escalation < STEP_THRESHOLD_LOW:
        return step_base_t * STEP_MULTIPLIERS[0]
    elif escalation < STEP_THRESHOLD_HIGH:
        return step_base_t * STEP_MULTIPLIERS[1]
    else:
        return step_base_t * STEP_MULTIPLIERS[2]


def _logarithmic_t(escalation, *, scale_t):
    """escalation <= 1 -> scale_t; else int(scale_t * 10 * ln(escalation))
    (float product, int() truncation). Verbatim: vdf_selector.py:202-204 /
    stateless_vdf_selector.py:337-340."""
    if escalation <= 1:
        return scale_t
    return int(scale_t * LOGARITHMIC_MULTIPLIER * math.log(escalation))


def _logistic_t(escalation, *, floor_t, ceiling_t):
    """S-curve with ceiling L, steepness k, midpoint x0, and an in-model
    floor: max(floor_t, int(val)) -- truncation before the floor max.
    OverflowError from math.exp saturates to L. Verbatim:
    vdf_selector.py:214-221 / stateless_vdf_selector.py:342-348."""
    L, k, x0 = ceiling_t, LOGISTIC_K, LOGISTIC_X0
    try:
        val = L / (1 + math.exp(-k * (escalation - x0)))
    except OverflowError:
        val = L
    return max(floor_t, int(val))


def _constant_t(*, scale_t):
    """T = scale_t, independent of escalation. The configured constant value
    passes through unchanged."""
    return scale_t


def compute_raw_t(model, escalation, *,
                  scale_t, step_base_t, logistic_floor_t, logistic_ceiling_t):
    """Raw growth-model evaluation: the selected model formula and nothing
    else.

    No zero-escalation policy (linear at escalation 0 returns 0), no
    clamping, no randomness, no validation beyond the model name, no side
    effects. All ``*_t`` values are in squarings; ``escalation`` is a
    dimensionless count. The dispatcher accepts the complete role set (the
    canonical pipeline binds every role on every call) but forwards only the
    relevant arguments to each private helper.

    Raises ValueError for an unknown model.
    """
    if model == "linear":
        return _linear_t(escalation, scale_t=scale_t)
    elif model == "exponential":
        return _exponential_t(escalation, scale_t=scale_t)
    elif model == "step":
        return _step_t(escalation, step_base_t=step_base_t)
    elif model == "logarithmic":
        return _logarithmic_t(escalation, scale_t=scale_t)
    elif model == "logistic":
        return _logistic_t(escalation, floor_t=logistic_floor_t,
                           ceiling_t=logistic_ceiling_t)
    elif model == "constant":
        return _constant_t(scale_t=scale_t)
    raise ValueError(
        f"model must be one of {sorted(SUPPORTED_GROWTH_MODELS)}, got {model!r}"
    )


# --- Zero-escalation policy stage (canonical D1) ---

def _select_base_t(model, escalation, *,
                   scale_t, step_base_t, logistic_floor_t, logistic_ceiling_t,
                   min_t):
    """Pipeline stages 1-3: validation, then the D1 zero policy, then raw
    model evaluation. Returns the deterministic PRE-RANDOMNESS base.

    D1 contract (approved): when escalation equals zero, model dispatch is
    SKIPPED and ``min_t`` becomes the pre-randomness base -- for every model
    identifier equally. The value returned here is a *base*, not a final T:
    the ordinary randomness and post-randomness clamping stages still
    execute after this stage (composed at compute_challenge_t). Validation
    runs first, so a negative or non-integer escalation raises before the
    zero policy is ever consulted (an unknown model name at escalation zero
    is also rejected, since dispatch is skipped only after the model name
    check below -- an intentional duplicate of compute_raw_t's check for
    fail-fast behavior, never of the mathematics).

    Private contract -- exactly two sanctioned consumers:
      1. ``compute_challenge_t`` (stage 4 input);
      2. the stateful selector's inert per-IP tracker bookkeeping, which
         historically recorded this same pre-clamp deterministic base.
    Pure: no RNG, no I/O, no shared state; all raw mathematics is delegated
    to ``compute_raw_t``, so this helper can never become a second source of
    T-growth semantics. Per-model role consumption (pinned by tests):
    linear/exponential/logarithmic read ``scale_t``; step reads
    ``step_base_t``; logistic reads ``logistic_floor_t`` and
    ``logistic_ceiling_t``.
    """
    _validate_escalation(escalation)
    if model not in SUPPORTED_GROWTH_MODELS:
        raise ValueError(
            f"model must be one of {sorted(SUPPORTED_GROWTH_MODELS)}, got {model!r}"
        )
    if escalation == 0:
        return min_t
    return compute_raw_t(model, escalation, scale_t=scale_t,
                         step_base_t=step_base_t,
                         logistic_floor_t=logistic_floor_t,
                         logistic_ceiling_t=logistic_ceiling_t)


# --- Clamp stages (canonical D3) ---

def _pre_randomness_clamp(raw_t, *, min_t, max_t):
    """Pipeline stage 4: clamp the selected base into [min_t, max_t] and
    carry it as float into the randomness stage. Verbatim shape of the
    pre-refactor stateless pre-clamp (stateless_vdf_selector.py:352):
    float(max(min_t, min(raw, max_t)))."""
    return float(max(min_t, min(raw_t, max_t)))


def _post_randomness_clamp(t, *, min_t, max_t):
    """Pipeline stage 6: clamp the randomized integer T back into
    [min_t, max_t]. Verbatim shape of the pre-refactor stateless post-clamp
    (stateless_vdf_selector.py:380-383): max(min_t, min(max_t, t))."""
    return max(min_t, min(max_t, t))


# --- Randomness application (canonical D4, pure half) ---

def apply_randomness_sample(t, randomness_sample):
    """Pipeline stage 5: apply an explicit relative randomness sample.

    PURE: consumes no RNG state, performs no I/O, touches no global state;
    deterministic for identical explicit inputs. The expression is the
    verbatim canonical (pre-refactor stateless) transformation
    (stateless_vdf_selector.py:378) and must never be algebraically
    rewritten:

        int(round(t * (1.0 + randomness_sample)))

    Python 3 banker's rounding applies at exact half-points. ``t`` is the
    pre-clamped base (float, squarings); ``randomness_sample`` is a
    dimensionless fraction with documented domain -1.0 < sample < 1.0,
    normally produced by ``sample_randomness`` as uniform(-alpha, +alpha)
    with alpha in [0, 1) -- the wrapper owns that relationship, and this
    function adds no sample-versus-alpha production exception. NaN and
    infinity propagate the interpreter's natural errors from int(round(...))
    (ValueError / OverflowError); both are unreachable through the adapter.
    """
    return int(round(t * (1.0 + randomness_sample)))


# --- Randomness sampling (canonical D4, non-pure half) ---

def sample_randomness(alpha, rng=random):
    """Draw one relative randomness sample for the given alpha.

    NON-PURE: consumes state from ``rng``. Never describe this function as
    deterministic -- seeding an RNG makes a *run* reproducible, not this
    function pure.

    Contract (canonical, from the pre-refactor stateless gate at
    stateless_vdf_selector.py:370-376):
      * ``alpha == 0`` (or negative, unreachable via validated selectors)
        returns 0.0 WITHOUT touching the RNG -- no state is consumed;
      * ``alpha > 0`` performs exactly one ``rng.uniform(-alpha, alpha)``
        call and forwards the returned sample unchanged.

    ``rng`` is injectable: any object with a ``uniform(a, b)`` method works
    (a private random.Random, or a fake recorder in tests). The default is
    the global ``random`` module, matching pre-refactor behavior.
    """
    if alpha > 0:
        return rng.uniform(-alpha, alpha)
    return 0.0


# --- Canonical pipeline composition ---

def compute_challenge_t(model, escalation, *,
                        scale_t, step_base_t,
                        logistic_floor_t, logistic_ceiling_t,
                        min_t, max_t,
                        randomness_sample=0.0):
    """The full canonical T pipeline, PURE: no RNG, no I/O, no mutable
    global state; deterministic for identical explicit inputs; side-effect
    free.

    Stage order (fixed by the approved plan):
      1. validate escalation (D6)                       [_validate_escalation]
      2. escalation == 0 -> min_t is the base, model dispatch skipped (D1)
      3. otherwise raw model evaluation                 [compute_raw_t]
      4. pre-randomness clamp to [min_t, max_t] (D3)    [_pre_randomness_clamp]
      5. apply the explicit randomness sample (D4)      [apply_randomness_sample]
      6. post-randomness clamp to [min_t, max_t] (D3)   [_post_randomness_clamp]

    ``constant`` model bypass: when model is ``"constant"``, D1 zero-escalation
    policy, clamping, and randomness are all bypassed. The configured value
    (``scale_t``) is returned directly after validation. This ensures the
    issued T equals the configured constant regardless of escalation, min_t,
    randomness, or selector-specific bindings.

    Preconditions owned by the caller (validated at selector construction):
    min_t >= 1 and min_t <= max_t. Units: every *_t in squarings.
    ``randomness_sample`` has documented domain -1.0 < sample < 1.0; the
    relationship to alpha belongs to the sampling wrapper.
    """
    _validate_escalation(escalation)
    if model == "constant":
        return scale_t
    base = _select_base_t(model, escalation, scale_t=scale_t,
                          step_base_t=step_base_t,
                          logistic_floor_t=logistic_floor_t,
                          logistic_ceiling_t=logistic_ceiling_t,
                          min_t=min_t)
    clamped = _pre_randomness_clamp(base, min_t=min_t, max_t=max_t)
    t = apply_randomness_sample(clamped, randomness_sample)
    return _post_randomness_clamp(t, min_t=min_t, max_t=max_t)


def draw_challenge_t(model, escalation, *,
                     scale_t, step_base_t,
                     logistic_floor_t, logistic_ceiling_t,
                     min_t, max_t,
                     alpha, rng=random):
    """Convenience wrapper: sample randomness, then run the pure pipeline.

    NON-PURE: consumes RNG state through ``sample_randomness`` (zero draws
    at alpha == 0, exactly one uniform(-alpha, alpha) at alpha > 0). Not
    deterministic; a seeded ``rng`` makes a run reproducible, nothing more.
    This is the single canonical entry point the selectors will call
    (module-object access: ``growth.draw_challenge_t(...)``).

    ``constant`` model: no RNG state is consumed regardless of alpha.
    """
    if model != "constant":
        sample = sample_randomness(alpha, rng=rng)
    else:
        sample = 0.0
    return compute_challenge_t(model, escalation, scale_t=scale_t,
                               step_base_t=step_base_t,
                               logistic_floor_t=logistic_floor_t,
                               logistic_ceiling_t=logistic_ceiling_t,
                               min_t=min_t, max_t=max_t,
                               randomness_sample=sample)
