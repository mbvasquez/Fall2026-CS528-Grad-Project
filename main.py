from pathlib import Path
from authentication import authenticate, load_users
from university import UniversitySystem
from rbac import check_access

BASE_DIR = Path(__file__).resolve().parent

def main():
    users = load_users(BASE_DIR / "data" / "users.json")
    university = UniversitySystem(
        data_dir=BASE_DIR / "data",
        audit_path=BASE_DIR / "audit.log",
    )

    print("=" * 30)
    print("University RBAC Demonstration")
    print("=" * 30 + "\n")
    username = input("Username: ").strip()
    password = input("Password: ")

    user = authenticate(username, password, users)
    if user is None:
        print("Login failed.")
        return

    print(f"\nWelcome, {user.username}")
    print("Roles:", ", ".join(sorted(user.roles)))

    while True:
        print("\n1. View courses")
        print("2. View grades for a student")
        print("3. Enter a grade")
        print("4. Modify a grade")
        print("5. Manage enrollment (registrar)")
        print("6. Exit")
        choice = input("Select: ").strip()

        try:
            if choice == "1":
                for course in university.view_courses(user):
                    print(course)
            elif choice == "2":
                student_id = input("Student ID: ").strip()
                print(university.view_grades(user, student_id))
            elif choice == "3":
                student_id = input("Student ID: ").strip()
                course_id = input("Course ID: ").strip()
                score = float(input("Score (0-100): "))
                university.enter_grade(user, student_id, course_id, score)
                print("Grade entered.")
            elif choice == "4":
                student_id = input("Student ID: ").strip()
                course_id = input("Course ID: ").strip()
                score = float(input("New score (0-100): "))
                university.modify_grade(user, student_id, course_id, score)
                print("Grade modified.")
            elif choice == "5":
                student_id = input("Student ID: ").strip()
                course_id = input("Course ID: ").strip()
                action = input("Action (enroll/drop): ").strip().lower()
                university.manage_enrollment(user, student_id, course_id, action)
                print("Enrollment updated.")
            elif choice == "6":
                break
            else:
                print("Unknown option.")
        except (PermissionError, ValueError) as error:
            print(f"Request rejected: {error}")

if __name__ == "__main__":
    main()
