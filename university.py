import json
from pathlib import Path
from permissions import Permission
from rbac import check_access
from roles import (get_role, effective_permissions, inherited_permissions,
                   load_role_overrides, save_role_permissions)
from audit import log_event
from authentication import hash_password

class UniversitySystem:
    def __init__(self, data_dir="data", audit_path="audit.log"):
        self.data_dir = Path(data_dir)
        self.audit_path = audit_path
        self.users = self._load("users.json")
        self.courses = self._load("courses.json")
        self.grades = self._load("grades.json")
        self.enrollments = self._load("enrollments.json")
        self.role_permissions_path = self.data_dir / "role_permissions.json"
        load_role_overrides(self.role_permissions_path)

    def _load(self, filename):
        with open(self.data_dir / filename, encoding="utf-8") as f:
            return json.load(f)

    def _save(self, filename, data):
        with open(self.data_dir / filename, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    def _record(self, user, action, allowed, details=""):
        log_event(user.username if user else "anonymous", action,
                  "GRANTED" if allowed else "DENIED", details, self.audit_path)

    def _require(self, actor, permission, action, details=""):
        if not check_access(actor, permission):
            self._record(actor, action, False, details)
            raise PermissionError(f"Missing permission: {permission.value}")

    def _find_user(self, username):
        for record in self.users:
            if record["username"] == username:
                return record
        raise ValueError(f"User not found: {username}")

    def list_users(self, actor):
        self._require(actor, Permission.MANAGE_USERS, "list_users")
        self._record(actor, "list_users", True)
        return [{"username": u["username"], "roles": sorted(u.get("roles", [])),
                 "active": u.get("active", True)} for u in self.users]

    def add_user(self, actor, username, password, role_name, student_id=None,
                 teaching_courses=None, department=None):
        self._require(actor, Permission.MANAGE_USERS, "add_user",
                      f"target={username}; role={role_name}")
        self._require(actor, Permission.ASSIGN_ROLES, "assign_role",
                      f"target={username}; role={role_name}")
        get_role(role_name)
        if not username or not password:
            raise ValueError("Username and password are required.")
        if any(u["username"] == username for u in self.users):
            raise ValueError("Username already exists.")
        if role_name == "Student" and not student_id:
            raise ValueError("Student ID is required for the Student role.")
        if student_id and any(u.get("student_id") == student_id for u in self.users):
            raise ValueError("Student ID already exists.")
        teaching_courses = set(teaching_courses or [])
        if not teaching_courses <= {c["course_id"] for c in self.courses}:
            raise ValueError("Unknown course.")
        password_hash, salt = hash_password(password)
        self.users.append({"username": username, "password_hash": password_hash,
                           "salt": salt, "roles": [role_name],
                           "student_id": student_id or None,
                           "teaching_courses": sorted(teaching_courses),
                           "department": department or None, "active": True})
        self._save("users.json", self.users)
        self._record(actor, "add_user_completed", True, f"{username}:{role_name}")

    def remove_user(self, actor, username):
        self._require(actor, Permission.MANAGE_USERS, "remove_user",
                      f"target={username}")
        target = self._find_user(username)
        if username == actor.username:
            self._record(actor, "remove_user", False, "own account")
            raise PermissionError("You cannot remove your own account.")
        self.users.remove(target)
        self._save("users.json", self.users)
        self._record(actor, "remove_user_completed", True, username)

    def assign_role(self, actor, username, role_name):
        self._require(actor, Permission.ASSIGN_ROLES, "assign_role",
                      f"target={username}; role={role_name}")
        get_role(role_name)
        target = self._find_user(username)
        if username == actor.username:
            self._record(actor, "assign_role", False, "own role assignments")
            raise PermissionError("You cannot change your own role assignments.")
        roles = set(target.get("roles", []))
        if role_name in roles:
            raise ValueError("User already has that role.")
        if ((role_name == "Registrar" and "Student" in roles) or
            (role_name == "Student" and "Registrar" in roles)):
            self._record(actor, "assign_role", False,
                         f"{username}:{role_name}; mutually exclusive roles")
            raise PermissionError("Student and Registrar roles are mutually exclusive.")
        roles.add(role_name)
        target["roles"] = sorted(roles)
        self._save("users.json", self.users)
        self._record(actor, "assign_role_completed", True, f"{username}:{role_name}")

    def remove_role(self, actor, username, role_name):
        self._require(actor, Permission.ASSIGN_ROLES, "remove_role",
                      f"target={username}; role={role_name}")
        get_role(role_name)
        target = self._find_user(username)
        if username == actor.username:
            self._record(actor, "remove_role", False, "own role assignments")
            raise PermissionError("You cannot change your own role assignments.")
        roles = set(target.get("roles", []))
        if role_name not in roles:
            raise ValueError("User does not have that role.")
        if role_name == "System Administrator" and target.get("active", True):
            count = sum(1 for u in self.users if u.get("active", True)
                        and "System Administrator" in u.get("roles", []))
            if count <= 1:
                self._record(actor, "remove_role", False,
                             f"{username}:{role_name}; last active administrator")
                raise PermissionError("Cannot remove the last active administrator.")
        roles.remove(role_name)
        target["roles"] = sorted(roles)
        self._save("users.json", self.users)
        self._record(actor, "remove_role_completed", True, f"{username}:{role_name}")

    def get_role_permission_details(self, actor, role_name):
        self._require(actor, Permission.MANAGE_ROLE_PERMISSIONS,
                      "view_role_permissions", role_name)
        role = get_role(role_name)
        self._record(actor, "view_role_permissions", True, role_name)
        return {
            "direct": sorted(p.value for p in role.permissions),
            "inherited": sorted(p.value for p in inherited_permissions(role_name)),
            "effective": sorted(p.value for p in effective_permissions(role_name)),
        }

    def set_role_permission(self, actor, role_name, permission_name, grant=True):
        self._require(actor, Permission.MANAGE_ROLE_PERMISSIONS,
                      "grant_permission" if grant else "revoke_permission",
                      f"{role_name}:{permission_name}")
        role = get_role(role_name)
        permission = Permission(permission_name)
        action = "grant_permission" if grant else "revoke_permission"
        if role_name == "System Administrator":
            self._record(actor, action, False,
                         f"{role_name}:{permission_name}; protected role")
            raise PermissionError("System Administrator role is protected.")
        protected = {Permission.MANAGE_USERS, Permission.ASSIGN_ROLES,
                     Permission.MANAGE_ROLE_PERMISSIONS}
        if grant and permission in protected:
            self._record(actor, action, False,
                         f"{role_name}:{permission_name}; protected permission")
            raise PermissionError("Administrative permissions cannot be delegated.")
        if not grant and permission in inherited_permissions(role_name) and permission not in role.permissions:
            raise ValueError("Permission is inherited; remove it from the parent role.")
        if grant:
            if permission in role.permissions:
                raise ValueError("Role already has this direct permission.")
            role.permissions.add(permission)
        else:
            if permission not in role.permissions:
                raise ValueError("Role does not have this direct permission.")
            role.permissions.remove(permission)
        save_role_permissions(self.role_permissions_path)
        self._record(actor, "role_permission_updated", True,
                     f"{role_name}:{permission_name};grant={grant}")

    def view_courses(self, user):
        allowed = check_access(user, Permission.VIEW_COURSES)
        self._record(user, "view_courses", allowed)
        if not allowed:
            raise PermissionError("You may not view courses.")
        return self.courses

    def add_course(self, user, course_id, name, department):
        self._require(user, Permission.MANAGE_COURSES, "add_course", course_id)
        if not course_id or not name or not department:
            raise ValueError("Course ID, name, and department are required.")
        if any(c["course_id"] == course_id for c in self.courses):
            raise ValueError("Course already exists.")
        self.courses.append({"course_id": course_id, "name": name,
                             "department": department})
        self._save("courses.json", self.courses)
        self._record(user, "add_course_completed", True, course_id)

    def remove_course(self, user, course_id):
        self._require(user, Permission.MANAGE_COURSES, "remove_course", course_id)
        if not any(c["course_id"] == course_id for c in self.courses):
            raise ValueError("Unknown course.")
        if any(r["course_id"] == course_id for r in self.enrollments + self.grades):
            raise ValueError("Cannot remove a course with enrollments or grades.")
        for record in self.users:
            if course_id in record.get("teaching_courses", []):
                record["teaching_courses"].remove(course_id)
        self.courses = [c for c in self.courses if c["course_id"] != course_id]
        self._save("users.json", self.users)
        self._save("courses.json", self.courses)
        self._record(user, "remove_course_completed", True, course_id)

    def view_grades(self, user, student_id):
        if not check_access(user, Permission.VIEW_GRADES):
            self._record(user, "view_grades", False, student_id)
            raise PermissionError("Missing VIEW_GRADES permission.")
        if "Student" in user.roles and user.student_id != student_id:
            self._record(user, "view_grades", False, "other student's grades")
            raise PermissionError("Students may only view their own grades.")
        if user.roles.intersection({"Professor", "Teaching Assistant", "Department Head"}):
            if not any(g["student_id"] == student_id and
                       g["course_id"] in user.teaching_courses for g in self.grades):
                self._record(user, "view_grades", False, "not assigned to course")
                raise PermissionError("No assigned course contains this student's grade.")
        elif "Student" not in user.roles and "Registrar" not in user.roles:
            self._record(user, "view_grades", False, "role cannot view grades")
            raise PermissionError("This role cannot view student grades.")
        result = [g for g in self.grades if g["student_id"] == student_id]
        self._record(user, "view_grades", True, student_id)
        return result

    def enter_grade(self, user, student_id, course_id, score):
        if not check_access(user, Permission.ENTER_GRADES):
            self._record(user, "enter_grade", False, course_id)
            raise PermissionError("Missing ENTER_GRADES permission.")
        if course_id not in user.teaching_courses:
            self._record(user, "enter_grade", False, f"not assigned to {course_id}")
            raise PermissionError("You are not assigned to this course.")
        if not 0 <= score <= 100:
            raise ValueError("Grade must be between 0 and 100.")
        if not any(c["course_id"] == course_id for c in self.courses):
            raise ValueError("Unknown course.")
        if any(g["student_id"] == student_id and g["course_id"] == course_id
               for g in self.grades):
            raise ValueError("Grade already exists.")
        self.grades.append({"student_id": student_id, "course_id": course_id,
                            "score": score, "finalized": False})
        self._save("grades.json", self.grades)
        self._record(user, "enter_grade", True, f"{student_id}/{course_id}")

    def modify_grade(self, user, student_id, course_id, score):
        if not check_access(user, Permission.MODIFY_GRADES):
            self._record(user, "modify_grade", False, course_id)
            raise PermissionError("Missing MODIFY_GRADES permission.")
        if course_id not in user.teaching_courses:
            self._record(user, "modify_grade", False, f"not assigned to {course_id}")
            raise PermissionError("You are not assigned to this course.")
        if not 0 <= score <= 100:
            raise ValueError("Grade must be between 0 and 100.")
        record = next((g for g in self.grades if g["student_id"] == student_id
                       and g["course_id"] == course_id), None)
        if record is None:
            raise ValueError("Grade record not found.")
        record["score"] = score
        self._save("grades.json", self.grades)
        self._record(user, "modify_grade", True, f"{student_id}/{course_id}")

    def manage_enrollment(self, user, student_id, course_id, action="enroll"):
        if not check_access(user, Permission.MANAGE_ENROLLMENTS):
            self._record(user, "manage_enrollment", False, course_id)
            raise PermissionError("Missing MANAGE_ENROLLMENTS permission.")
        if not any(c["course_id"] == course_id for c in self.courses):
            raise ValueError("Unknown course.")
        exists = any(e["student_id"] == student_id and e["course_id"] == course_id
                     for e in self.enrollments)
        if action == "enroll" and not exists:
            self.enrollments.append({"student_id": student_id, "course_id": course_id})
        elif action == "drop" and exists:
            self.enrollments = [e for e in self.enrollments
                if not (e["student_id"] == student_id and e["course_id"] == course_id)]
        else:
            raise ValueError("Enrollment action is not applicable.")
        self._save("enrollments.json", self.enrollments)
        self._record(user, "manage_enrollment", True, f"{action}:{student_id}/{course_id}")
