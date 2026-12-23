"""Reads and writes patient records."""
from dataclasses import dataclass

from app.vault import lookup_hash, seal, unseal


@dataclass
class Patient:
    id: int
    name: str
    health_number: str
    notes: str


def add_patient(db, name: str, health_number: str, notes: str = "") -> int:
    cursor = db.execute(
        "INSERT INTO patients (name, health_number, lookup, notes) VALUES (?, ?, ?, ?)",
        (
            seal("name", name),
            seal("health-number", health_number),
            lookup_hash(health_number),
            seal("notes", notes),
        ),
    )
    db.commit()
    return cursor.lastrowid


def find_by_health_number(db, health_number: str) -> Patient | None:
    row = db.execute(
        "SELECT id, name, health_number, notes FROM patients WHERE lookup = ?",
        (lookup_hash(health_number),),
    ).fetchone()
    return _to_patient(row) if row else None


def append_note(db, patient: Patient, author: str, text: str) -> None:
    notes = f"{patient.notes}\n{author}: {text}".strip()
    db.execute("UPDATE patients SET notes = ? WHERE id = ?", (seal("notes", notes), patient.id))
    db.commit()


def _to_patient(row) -> Patient:
    return Patient(
        id=row["id"],
        name=unseal("name", row["name"]),
        health_number=unseal("health-number", row["health_number"]),
        notes=unseal("notes", row["notes"]),
    )
