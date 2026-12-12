"""Policy constants. **PROPOSED** values for Con to tune. They are not measurements.

The engine reads these as module attributes at call time (``policy.FIX_ROUNDS_MAX``),
so changing them here (or in a test) changes behavior.
"""

FIX_ROUNDS_MAX = 2                      # PROPOSED: fix rounds before ESCALATE(BUDGET)
HOP_CAP = 12                            # PROPOSED: total hops per PR before ESCALATE(HOP_CAP)
STALE_AFTER_MS = 24 * 60 * 60 * 1000    # PROPOSED: 24 hours with no transition -> WAIT(stalled=true)

STATUS = "PROPOSED"
