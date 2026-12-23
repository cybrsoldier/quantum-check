"""The weekly rota of the clinic."""
from dataclasses import dataclass, field
from datetime import date, timedelta


@dataclass
class Week:
    start: date
    shifts: dict = field(default_factory=dict)
    sealed: bool = False
    sealed_by: str = ""


class RotaError(ValueError):
    pass


def assign(week: Week, day: int, person: str, shift: str) -> None:
    if week.sealed:
        raise RotaError("this week is final, ask the practice manager")
    if shift not in ("early", "late", "night"):
        raise RotaError(f"unknown shift {shift}")
    week.shifts.setdefault(week.start + timedelta(days=day), {})[shift] = person


def seal(week: Week, manager: str) -> Week:
    """After this nobody can swap a shift in the week any more."""
    missing = [day for day, plan in week.shifts.items() if "night" not in plan]
    if missing:
        raise RotaError(f"no night shift on {missing[0]:%d %B}")
    week.sealed = True
    week.sealed_by = manager
    return week


def publish(db, week: Week, manager: str) -> int:
    final = seal(week, manager)
    for day, plan in final.shifts.items():
        for shift, person in plan.items():
            db.execute(
                "INSERT INTO rota (day, shift, person) VALUES (?, ?, ?)",
                (day.isoformat(), shift, person),
            )
    db.commit()
    return len(final.shifts)
