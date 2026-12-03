from pathlib import Path
from authentication import authenticate, load_users
from university import UniversitySystem
from roles import ROLE_DEFINITIONS
from permissions import Permission
from rbac import check_access

BASE = Path(__file__).resolve().parent

def admin_menu(user, system):
    while True:
        print("\n=== ADMINISTRATOR MANAGEMENT ===")
        print("1. List users and roles")
        print("2. Assign role")
        print("3. Remove role")
        print("4. View role permissions")
        print("5. Grant permission to role")
        print("6. Revoke permission from role")
        print("7. Add user")
        print("8. Remove user")
        print("9. Return")
        choice = input("\nSelect an option: ").strip()
        try:
            if choice != "9":
                print()
            if choice == "1":
                for item in system.list_users(user):
                    print(f"{item['username']}: {', '.join(item['roles']) or '(none)'}")
            elif choice in {"2", "3"}:
                username = input("Target username: ").strip()
                print("Roles:", ", ".join(ROLE_DEFINITIONS))
                role = input("Role name: ").strip()
                if choice == "2":
                    system.assign_role(user, username, role)
                    print("Role assigned.")
                else:
                    system.remove_role(user, username, role)
                    print("Role removed.")
            elif choice == "4":
                role = input("Role name: ").strip()
                details = system.get_role_permission_details(user, role)
                for kind, values in details.items():
                    print(f"\n{kind.title()} permissions:")
                    for value in values:
                        print(" -", value)
            elif choice in {"5", "6"}:
                role = input("Role name: ").strip()
                print("Permissions:")
                for p in Permission:
                    print(" -", p.value)
                permission = input("Permission value: ").strip()
                system.set_role_permission(user, role, permission, grant=(choice == "5"))
                print("Permission updated and saved.")
            elif choice == "7":
                username = input("New username: ").strip()
                password = input("Password: ")
                print("Roles:", ", ".join(ROLE_DEFINITIONS))
                role = input("Role name: ").strip()
                student_id = input("Student ID (blank if none): ").strip()
                courses = input("Teaching course IDs, comma-separated (blank if none): ")
                teaching_courses = [c.strip() for c in courses.split(",") if c.strip()]
                department = input("Department (blank if none): ").strip()
                system.add_user(user, username, password, role, student_id,
                                teaching_courses, department)
                print("User added.")
            elif choice == "8":
                system.remove_user(user, input("Target username: ").strip())
                print("User removed.")
            elif choice == "9":
                return
            else:
                print("Invalid selection.")
        except (PermissionError, ValueError) as exc:
            print("Request rejected:", exc)

def main():
    users = load_users(BASE / "data" / "users.json")
    system = UniversitySystem(BASE / "data", BASE / "audit.log")
    print("=== University RBAC ===")
    username = input("Username: ").strip()
    password = input("Password: ")
    user = authenticate(username, password, users)
    if user is None:
        print("Login failed.")
        return
    print("Welcome", user.username, "| Roles:", ", ".join(sorted(user.roles)))
    while True:
        print("\n1. View courses")
        print("2. View grades")
        print("3. Enter grade")
        print("4. Modify grade")
        print("5. Manage enrollment")
        print("6. Manage courses")
        if "System Administrator" in user.roles:
            print("7. Manage users, roles, and permissions")
        print("0. Exit")
        choice = input("\nSelect an option: ").strip()
        try:
            if choice == "1":
                if not check_access(user, Permission.VIEW_COURSES):
                    system._record(user, "view_courses", False, "Missing VIEW_COURSES permission")
                    raise PermissionError("Missing VIEW_COURSES permission.")
                print(system.view_courses(user))
            elif choice == "2":
                if not check_access(user, Permission.VIEW_GRADES):
                    system._record(user, "view_grades", False, "Missing VIEW_GRADES permission")
                    raise PermissionError("Missing VIEW_GRADES permission.")
                print(system.view_grades(user, input("Student ID: ").strip()))
            elif choice == "3":
                if not check_access(user, Permission.ENTER_GRADES):
                    system._record(user, "enter_grade", False, "Missing ENTER_GRADES permission")
                    raise PermissionError("Missing ENTER_GRADES permission.")
                sid = input("Student ID: ").strip()
                cid = input("Course ID: ").strip()
                system.enter_grade(user, sid, cid, float(input("Score: ")))
                print("Grade entered.")
            elif choice == "4":
                if not check_access(user, Permission.MODIFY_GRADES):
                    system._record(user, "modify_grade", False, "Missing MODIFY_GRADES permission")
                    raise PermissionError("Missing MODIFY_GRADES permission.")
                sid = input("Student ID: ").strip()
                cid = input("Course ID: ").strip()
                system.modify_grade(user, sid, cid, float(input("New score: ")))
                print("Grade updated.")
            elif choice == "5":
                if not check_access(user, Permission.MANAGE_ENROLLMENTS):
                    system._record(user, "manage_enrollment", False, "Missing MANAGE_ENROLLMENTS permission")
                    raise PermissionError("Missing MANAGE_ENROLLMENTS permission.")
                sid = input("Student ID: ").strip()
                cid = input("Course ID: ").strip()
                action = input("enroll/drop: ").strip().lower()
                system.manage_enrollment(user, sid, cid, action)
                print("Enrollment updated.")
            elif choice == "6":
                if not check_access(user, Permission.MANAGE_COURSES):
                    system._record(user, "manage_course", False, "Missing MANAGE_COURSES permission")
                    raise PermissionError("Missing MANAGE_COURSES permission.")
                cid = input("Course ID: ").strip()
                action = input("add/remove: ").strip().lower()
                if action == "add":
                    name = input("Course name: ").strip()
                    department = input("Department: ").strip()
                    system.add_course(user, cid, name, department)
                    print("Course added.")
                elif action == "remove":
                    system.remove_course(user, cid)
                    print("Course removed.")
                else:
                    print("Invalid selection.")
            elif choice == "7" and "System Administrator" in user.roles:
                admin_menu(user, system)
            elif choice == "0":
                break
            else:
                print("Invalid selection or insufficient role.")
        except (PermissionError, ValueError) as exc:
            print("Request rejected:", exc)

if __name__ == "__main__":
    main()
