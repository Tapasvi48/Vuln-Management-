"""The single status axis a unique vulnerability carries.

This replaces the old pair of fields (`status` = open|remediated|risk_accepted and
`solution_status` = solution_available|solution_not_available|no_response), which
overlapped and left users guessing which one meant "done".

`collapse_solution_status` is the one place the old-to-new mapping is written. Migration
0011 imports and calls it row by row rather than re-expressing the same rules in SQL - two
copies of this mapping would eventually disagree.

Note what is deliberately lost: "no fix exists" and "nobody replied yet" both land on
solution_not_available. Whether a SPOC was actually asked is answered by notification_batch
history, not by this field.
"""

SOLUTION_AVAILABLE = "solution_available"
SOLUTION_NOT_AVAILABLE = "solution_not_available"
RESOLVED = "resolved"
# Nobody has said anything about this vulnerability yet - where every new one starts.
NO_REMARK = "no_remark"

# The three open states the owners report, plus closed:
#   solution_available      - "Solution available - rollout pending"
#   solution_not_available  - "Solution not available" (fix depends on the OEM; vendor name,
#                              case reference and follow-up date apply - see
#                              app/remediation/deadlines.py)
#   no_remark               - "No remark"
#   resolved                - closed, by a person or by a rescan
SOLUTION_STATUS_VALUES: tuple[str, ...] = (
    SOLUTION_AVAILABLE,
    SOLUTION_NOT_AVAILABLE,
    NO_REMARK,
    RESOLVED,
)
STATUS_LABELS = {
    SOLUTION_AVAILABLE: "Solution available - rollout pending",
    SOLUTION_NOT_AVAILABLE: "Solution not available",
    NO_REMARK: "No remark",
    RESOLVED: "Resolved",
}

DEFAULT_SOLUTION_STATUS = NO_REMARK

# Legacy vulnerability_group.status values, pre-0011.
_LEGACY_STATUS_REMEDIATED = "remediated"


def collapse_solution_status(status: str | None, solution_status: str | None) -> str:
    """Map a pre-0011 (status, solution_status) pair onto the single new value.

    `status='remediated'` wins outright: the work is done, whatever the owner last said
    about fix availability. Everything else keeps its solution_status when that value
    survived the collapse, and falls back to solution_not_available otherwise - which
    absorbs the retired `no_response` as well as any junk left by older code.
    """
    if status == _LEGACY_STATUS_REMEDIATED:
        return RESOLVED
    if solution_status in SOLUTION_STATUS_VALUES:
        return solution_status
    return SOLUTION_NOT_AVAILABLE
