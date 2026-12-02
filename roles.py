from dataclasses import dataclass, field
from permissions import Permission

@dataclass
class Role:
    name: str
    permissions: set[Permission] = field(default_factory=set)
    inherits: set[str] = field(default_factory=set)

ROLE_DEFINITIONS = {
    "Student": Role("Student", {
        Permission.VIEW_PROFILE, Permission.EDIT_PROFILE,
        Permission.VIEW_GRADES, Permission.VIEW_COURSES,
    }),
    "Teaching Assistant": Role("Teaching Assistant", {
        Permission.VIEW_PROFILE, Permission.EDIT_PROFILE,
        Permission.VIEW_GRADES, Permission.VIEW_COURSES,
        Permission.VIEW_ENROLLMENTS, Permission.ENTER_GRADES,
    }),
    "Professor": Role("Professor", {
        Permission.VIEW_PROFILE, Permission.EDIT_PROFILE,
        Permission.VIEW_GRADES, Permission.VIEW_COURSES,
        Permission.VIEW_ENROLLMENTS, Permission.ENTER_GRADES,
        Permission.MODIFY_GRADES, Permission.CREATE_COURSES,
    }, {"Teaching Assistant"}),
    "Registrar": Role("Registrar", {
        Permission.VIEW_PROFILE, Permission.EDIT_PROFILE,
        Permission.VIEW_COURSES, Permission.VIEW_ENROLLMENTS,
        Permission.MANAGE_ENROLLMENTS, Permission.VIEW_FACULTY,
    }),
    "Department Head": Role("Department Head", {
        Permission.VIEW_PROFILE, Permission.EDIT_PROFILE,
        Permission.VIEW_COURSES, Permission.VIEW_ENROLLMENTS,
        Permission.VIEW_FACULTY, Permission.CREATE_COURSES,
    }, {"Professor"}),
    "System Administrator": Role("System Administrator", {
        Permission.VIEW_PROFILE, Permission.EDIT_PROFILE,
        Permission.MANAGE_USERS, Permission.ASSIGN_ROLES,
    }),
}

def get_role(role_name: str) -> Role:
    """Return a configured role, raising ValueError for unknown roles."""
    try:
        return ROLE_DEFINITIONS[role_name]
    except KeyError as exc:
        raise ValueError(f"Unknown role: {role_name}") from exc

def effective_permissions(role_name: str, seen=None) -> set[Permission]:
    """Return a role's permissions, including inherited permissions."""
    seen = set() if seen is None else seen
    if role_name in seen:
        raise ValueError("Cycle detected in role hierarchy")
    seen.add(role_name)

    role = get_role(role_name)
    result = set(role.permissions)
    for parent_name in role.inherits:
        result |= effective_permissions(parent_name, seen.copy())
    return result
