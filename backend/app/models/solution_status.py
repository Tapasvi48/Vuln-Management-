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
# The fix depends on someone outside the team - the OEM/vendor has been asked and has not
# delivered yet. Carries a vendor name, case reference and next follow-up date on the group
# (see app/remediation/deadlines.py); the deadline clock keeps running.
AWAITING_VENDOR = "awaiting_vendor"

SOLUTION_STATUS_VALUES: tuple[str, ...] = (
    SOLUTION_AVAILABLE,
    SOLUTION_NOT_AVAILABLE,
    AWAITING_VENDOR,
    RESOLVED,
)

DEFAULT_SOLUTION_STATUS = SOLUTION_NOT_AVAILABLE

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
    return DEFAULT_SOLUTION_STATUS
