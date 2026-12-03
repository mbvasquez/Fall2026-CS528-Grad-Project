import json
from pathlib import Path
from dataclasses import dataclass, field
from permissions import Permission

@dataclass
class Role:
    name: str
    permissions: set[Permission] = field(default_factory=set)
    inherits: set[str] = field(default_factory=set)

ROLE_DEFINITIONS = {
    "Student": Role("Student", {Permission.VIEW_PROFILE, Permission.EDIT_PROFILE,
        Permission.VIEW_GRADES, Permission.VIEW_COURSES}),
    "Teaching Assistant": Role("Teaching Assistant", {Permission.VIEW_PROFILE,
        Permission.EDIT_PROFILE, Permission.VIEW_GRADES, Permission.VIEW_COURSES,
        Permission.VIEW_ENROLLMENTS, Permission.ENTER_GRADES}),
    "Professor": Role("Professor", {Permission.VIEW_PROFILE, Permission.EDIT_PROFILE,
        Permission.VIEW_GRADES, Permission.VIEW_COURSES, Permission.VIEW_ENROLLMENTS,
        Permission.ENTER_GRADES, Permission.MODIFY_GRADES, Permission.CREATE_COURSES},
        {"Teaching Assistant"}),
    "Registrar": Role("Registrar", {Permission.VIEW_PROFILE, Permission.EDIT_PROFILE,
        Permission.VIEW_COURSES, Permission.VIEW_ENROLLMENTS,
        Permission.MANAGE_ENROLLMENTS, Permission.VIEW_FACULTY,
        Permission.MANAGE_COURSES}),
    "Department Head": Role("Department Head", {Permission.VIEW_PROFILE,
        Permission.EDIT_PROFILE, Permission.VIEW_COURSES, Permission.VIEW_ENROLLMENTS,
        Permission.VIEW_FACULTY, Permission.CREATE_COURSES}, {"Professor"}),
    "System Administrator": Role("System Administrator", {Permission.VIEW_PROFILE,
        Permission.EDIT_PROFILE, Permission.MANAGE_USERS, Permission.ASSIGN_ROLES,
        Permission.MANAGE_ROLE_PERMISSIONS}),
}

def get_role(name):
    try:
        return ROLE_DEFINITIONS[name]
    except KeyError as exc:
        raise ValueError(f"Unknown role: {name}") from exc

def effective_permissions(name, seen=None):
    seen = set() if seen is None else seen
    if name in seen:
        raise ValueError("Cycle in role hierarchy")
    seen.add(name)
    role = get_role(name)
    result = set(role.permissions)
    for parent in role.inherits:
        result |= effective_permissions(parent, seen.copy())
    return result

def inherited_permissions(name):
    result = set()
    for parent in get_role(name).inherits:
        result |= effective_permissions(parent)
    return result

def load_role_overrides(path):
    path = Path(path)
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        for name, values in data.items():
            get_role(name).permissions = {Permission(v) for v in values}

def save_role_permissions(path):
    path = Path(path)
    data = {name: sorted(p.value for p in role.permissions)
            for name, role in ROLE_DEFINITIONS.items()}
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
