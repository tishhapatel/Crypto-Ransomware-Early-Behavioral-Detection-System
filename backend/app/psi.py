from typing import List
import math

def _bucketize(values: List[float], bins: int = 10):
    if not values:
        return []
    vmin, vmax = min(values), max(values)
    if vmax == vmin:
        return [len(values)] + [0]*(bins-1)
    step = (vmax - vmin) / bins
    counts = [0]*bins
    for v in values:
        idx = min(bins-1, max(0, int((v - vmin) / step)))
        counts[idx] += 1
    return counts

def psi(base: List[float], current: List[float], bins: int = 10) -> float:
    if not base or not current:
        return 0.0
    b_counts = _bucketize(base, bins)
    c_counts = _bucketize(current, bins)
    b_total = sum(b_counts)
    c_total = sum(c_counts)
    psi_val = 0.0
    for b, c in zip(b_counts, c_counts):
        bp = max(b / b_total, 1e-6)
        cp = max(c / c_total, 1e-6)
        psi_val += (cp - bp) * math.log(cp / bp)
    return float(psi_val)

