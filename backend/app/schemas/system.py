from pydantic import BaseModel


class SystemNotification(BaseModel):
    """One line in the notification centre.

    The feed is derived, not stored: every item is computed from state the pipeline already
    keeps (run progress, the last model error, which feed keys are configured). Nothing here
    is a message someone chose to write - which is the point, because a queue of persisted
    alerts goes stale the moment the underlying problem is fixed, and this cannot.
    """

    #: Stable across polls for the same underlying condition, so the UI can track what the
    #: user has already seen without the item jumping identity on every refresh.
    id: str
    level: str  # error | warning | success | info
    title: str
    detail: str | None = None
    #: Which part of the platform this is about — shown as a chip, and used for grouping.
    source: str  # ranking | model | feeds | email
    #: ISO timestamp of the underlying event, when there is one.
    at: str | None = None
    #: In-app route that fixes or explains it, e.g. "/settings".
    action_path: str | None = None
    action_label: str | None = None
    #: Progress for an in-flight job, 0..1. Null for everything else.
    progress: float | None = None
    progress_label: str | None = None


class SystemNotificationsOut(BaseModel):
    items: list[SystemNotification]
    error_count: int
    warning_count: int
    #: True while a prioritization/ranking run is in flight, so the UI can poll faster and
    #: show the rail badge as "busy" rather than as a problem count.
    running: bool
