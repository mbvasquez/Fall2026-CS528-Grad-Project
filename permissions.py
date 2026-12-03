from enum import Enum

class Permission(str, Enum):
    VIEW_GRADES = "view_grades"
    ENTER_GRADES = "enter_grades"
    MODIFY_GRADES = "modify_grades"
    VIEW_COURSES = "view_courses"
    MANAGE_COURSES = "manage_courses"
    MANAGE_ENROLLMENTS = "manage_enrollments"
    VIEW_FACULTY = "view_faculty"
    MANAGE_USERS = "manage_users"
    ASSIGN_ROLES = "assign_roles"
    MANAGE_ROLE_PERMISSIONS = "manage_role_permissions"
