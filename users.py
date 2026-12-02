from dataclasses import dataclass, field


@dataclass
class User:
    username: str
    password_hash: str
    salt: str
    roles: set[str] = field(default_factory=set)
    student_id: str | None = None
    teaching_courses: set[str] = field(default_factory=set)
    department: str | None = None
    active: bool = True

    @classmethod
    def from_dict(cls, data: dict):
        return cls(
            username=data["username"],
            password_hash=data["password_hash"],
            salt=data["salt"],
            roles=set(data.get("roles", [])),
            student_id=data.get("student_id"),
            teaching_courses=set(data.get("teaching_courses", [])),
            department=data.get("department"),
            active=data.get("active", True),
        )
