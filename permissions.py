from enum import Enum

class Permission(str, Enum):
    VIEW_PROFILE = "view_profile"
    EDIT_PROFILE = "edit_profile"
    VIEW_GRADES = "view_grades"
    ENTER_GRADES = "enter_grades"
    MODIFY_GRADES = "modify_grades"
    VIEW_COURSES = "view_courses"
    CREATE_COURSES = "create_courses"
    MANAGE_COURSES = "manage_courses"
    VIEW_ENROLLMENTS = "view_enrollments"
    MANAGE_ENROLLMENTS = "manage_enrollments"
    VIEW_FACULTY = "view_faculty"
    MANAGE_USERS = "manage_users"
    ASSIGN_ROLES = "assign_roles"
    MANAGE_ROLE_PERMISSIONS = "manage_role_permissions"
