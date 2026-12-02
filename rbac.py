from permissions import Permission
from roles import effective_permissions

def check_access(user, permission: Permission) -> bool:
    """
    Core RBAC decision: active user + at least one assigned role
    grants the requested permission (including inherited permissions).
    Resource-specific rules belong in university.py.
    """
    if user is None or not user.active:
        return False

    for role_name in user.roles:
        try:
            if permission in effective_permissions(role_name):
                return True
        except ValueError:
            # Unknown role or invalid hierarchy: fail closed.
            return False
    return False
