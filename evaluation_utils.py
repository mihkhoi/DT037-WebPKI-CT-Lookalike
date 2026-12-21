"""Pure metrics for an independently labelled reference pool.

These functions do not train a model or produce field-accuracy claims.
The bootstrap describes uncertainty within the current reference pool,
resampling registered-domain clusters rather than individual URL reports.
"""

import math
from numbers import Integral, Real

import numpy as np


def _integer(name, value, minimum):
    if isinstance(value, bool) or not isinstance(value, Integral):
        raise ValueError(f"{name} must be an integer.")
    value = int(value)
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}.")
    return value


def retrieval_metrics(relevances, total_relevant, k):
    """Return binary ranking metrics at the available top-k positions.

    ``relevances`` is the ranked list of independent binary reference labels;
    the scoring algorithm must not generate those labels. ``total_relevant``
    is the positive-reference count in the evaluation pool, including any
    positive items outside the supplied ranking. Precision uses k_effective,
    never unavailable positions. No positives means recall/nDCG are undefined;
    an empty ranking also has undefined precision and nDCG.
    """
    k = _integer("k", k, 1)
    total_relevant = _integer("total_relevant", total_relevant, 0)

    try:
        labels = list(relevances)
    except TypeError as error:
        raise ValueError("relevances must be an iterable of binary labels.") from error

    if any(not isinstance(label, Real) or label not in (0, 1) for label in labels):
        raise ValueError("relevances must contain only binary numeric labels.")

    labels = [int(label) for label in labels]
    if total_relevant < sum(labels):
        raise ValueError("total_relevant is smaller than the supplied positive count.")

    effective = min(k, len(labels))
    selected = labels[:effective]
    hits = sum(selected)
    precision = hits / effective if effective else None
    recall = hits / total_relevant if total_relevant else None

    ideal_hits = min(effective, total_relevant)
    if ideal_hits:
        dcg = math.fsum(
            relevance / math.log2(position + 2)
            for position, relevance in enumerate(selected)
        )
        ideal_dcg = math.fsum(
            1.0 / math.log2(position + 2)
            for position in range(ideal_hits)
        )
        ndcg = dcg / ideal_dcg
    else:
        ndcg = None

    return {
        "k_requested": k,
        "k_effective": effective,
        "hits": hits,
        "precision_at_k": precision,
        "recall_at_k": recall,
        "ndcg_at_k": ndcg,
    }


def cluster_ratio_interval(
    numerators, denominators, seed=20261210, replicates=1000
):
    """Percentile 95% cluster-bootstrap interval for a ratio of totals.

    Each aligned array position is one registered-domain cluster, not a URL
    row. Numerators may be signed for paired method differences, but their
    absolute values cannot exceed their nonnegative denominators.

    Only denominator-positive, reference-bearing clusters are retained and
    counted in ``clusters``. Zero-reference clusters cannot create apparent
    support for a confidence interval. Resampling is uniform over retained
    clusters; it is not weighted by their number of URL reports. Preserve
    cluster order and use the same seed/denominators for paired comparisons.

    This interval concerns the current reference pool, not Internet-wide
    detection accuracy, annotator uncertainty, or a train/test procedure.
    """
    replicates = _integer("replicates", replicates, 1)
    seed = _integer("seed", seed, 0)

    try:
        numerator = np.asarray(list(numerators), dtype=float)
        denominator = np.asarray(list(denominators), dtype=float)
    except (TypeError, ValueError) as error:
        raise ValueError("Cluster contributions must be numeric iterables.") from error

    if numerator.ndim != 1 or denominator.ndim != 1:
        raise ValueError("Cluster contributions must be one-dimensional.")
    if numerator.shape != denominator.shape:
        raise ValueError("Numerator and denominator arrays must have equal lengths.")
    if not np.all(np.isfinite(numerator)) or not np.all(np.isfinite(denominator)):
        raise ValueError("Cluster contributions must be finite.")
    if np.any(denominator < 0):
        raise ValueError("Denominators cannot be negative.")
    if np.any(np.abs(numerator) > denominator):
        raise ValueError("Absolute numerators cannot exceed their denominators.")

    keep = denominator > 0
    numerator = numerator[keep]
    denominator = denominator[keep]
    clusters = len(denominator)

    result = {
        "estimate": None,
        "ci_low": None,
        "ci_high": None,
        "clusters": clusters,
        "replicates": replicates,
        "seed": seed,
        "status": "no_reference_labels",
    }
    if not clusters:
        return result

    try:
        total_numerator = math.fsum(numerator)
        total_denominator = math.fsum(denominator)
    except OverflowError as error:
        raise ValueError("Cluster totals exceed the supported numeric range.") from error

    result["estimate"] = total_numerator / total_denominator
    if clusters < 2:
        result["status"] = "too_few_clusters"
        return result

    rng = np.random.default_rng(seed)
    ratios = np.empty(replicates, dtype=float)
    for index in range(replicates):
        sample = rng.integers(0, clusters, size=clusters)
        ratios[index] = (
            np.sum(numerator[sample]) / np.sum(denominator[sample])
        )

    low, high = np.quantile(ratios, [0.025, 0.975])
    result.update({
        "ci_low": float(low),
        "ci_high": float(high),
        "status": "ok",
    })
    return result
