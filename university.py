import json
from pathlib import Path
from permissions import Permission
from rbac import check_access
from audit import log_event

class UniversitySystem:
    def __init__(self, data_dir="data", audit_path="audit.log"):
        self.data_dir = Path(data_dir)
        self.audit_path = audit_path
        self.users = self._load("users.json")
        self.courses = self._load("courses.json")
        self.grades = self._load("grades.json")
        self.enrollments = self._load("enrollments.json")

    def _load(self, filename):
        with open(self.data_dir / filename, "r", encoding="utf-8") as file:
            return json.load(file)

    def _record(self, user, action, allowed, details=""):
        log_event(
            user.username if user else "anonymous",
            action,
            "GRANTED" if allowed else "DENIED",
            details,
            self.audit_path,
        )

    def view_courses(self, user):
        allowed = check_access(user, Permission.VIEW_COURSES)
        self._record(user, "view_courses", allowed)
        if not allowed:
            raise PermissionError("You may not view courses.")
        return self.courses

    def view_grades(self, user, student_id):
        """Students see their own grades; faculty see grades for assigned courses."""
        if not check_access(user, Permission.VIEW_GRADES):
            self._record(user, "view_grades", False, f"student_id={student_id}")
            raise PermissionError("Missing VIEW_GRADES permission.")

        if "Student" in user.roles:
            allowed = user.student_id == student_id
            if not allowed:
                self._record(user, "view_grades", False, "Attempt to view another student's grades")
                raise PermissionError("Students may only view their own grades.")

        elif user.roles.intersection({"Professor", "Teaching Assistant", "Department Head"}):
            allowed = any(
                grade["student_id"] == student_id
                and grade["course_id"] in user.teaching_courses
                for grade in self.grades
            )
            if not allowed:
                self._record(user, "view_grades", False, "Student is not in an assigned course")
                raise PermissionError("No assigned course contains this student's grade.")

        elif "Registrar" not in user.roles:
            self._record(user, "view_grades", False)
            raise PermissionError("This role cannot view student grades.")

        result = [g for g in self.grades if g["student_id"] == student_id]
        self._record(user, "view_grades", True, f"student_id={student_id}")
        return result

    def enter_grade(self, user, student_id, course_id, score):
        if not check_access(user, Permission.ENTER_GRADES):
            self._record(user, "enter_grade", False, f"course_id={course_id}")
            raise PermissionError("Missing ENTER_GRADES permission.")
        if course_id not in user.teaching_courses:
            self._record(user, "enter_grade", False, f"course_id={course_id}")
            raise PermissionError("You are not assigned to this course.")
        if not 0 <= score <= 100:
            raise ValueError("Grade must be between 0 and 100.")
        if not any(c["course_id"] == course_id for c in self.courses):
            raise ValueError("Unknown course.")

        existing = next(
            (g for g in self.grades
             if g["student_id"] == student_id and g["course_id"] == course_id),
            None,
        )
        if existing:
            raise ValueError("A grade already exists; use the modification workflow.")
        self.grades.append({
            "student_id": student_id,
            "course_id": course_id,
            "score": score,
            "finalized": False,
        })
        self._save("grades.json", self.grades)
        self._record(user, "enter_grade", True, f"{student_id}/{course_id}")
        return True

    def modify_grade(self, user, student_id, course_id, score):
        if not check_access(user, Permission.MODIFY_GRADES):
            self._record(user, "modify_grade", False, f"course_id={course_id}")
            raise PermissionError("Missing MODIFY_GRADES permission.")
        if course_id not in user.teaching_courses:
            self._record(user, "modify_grade", False, f"course_id={course_id}")
            raise PermissionError("You are not assigned to this course.")
        if not 0 <= score <= 100:
            raise ValueError("Grade must be between 0 and 100.")

        record = next(
            (g for g in self.grades
             if g["student_id"] == student_id and g["course_id"] == course_id),
            None,
        )
        if record is None:
            raise ValueError("Grade record not found.")
        record["score"] = score
        self._save("grades.json", self.grades)
        self._record(user, "modify_grade", True, f"{student_id}/{course_id}")
        return True

    def manage_enrollment(self, user, student_id, course_id, action="enroll"):
        if not check_access(user, Permission.MANAGE_ENROLLMENTS):
            self._record(user, "manage_enrollment", False, course_id)
            raise PermissionError("Missing MANAGE_ENROLLMENTS permission.")
        if not any(c["course_id"] == course_id for c in self.courses):
            raise ValueError("Unknown course.")

        existing = any(
            e["student_id"] == student_id and e["course_id"] == course_id
            for e in self.enrollments
        )
        if action == "enroll" and not existing:
            self.enrollments.append({"student_id": student_id, "course_id": course_id})
        elif action == "drop" and existing:
            self.enrollments = [
                e for e in self.enrollments
                if not (e["student_id"] == student_id and e["course_id"] == course_id)
            ]
        else:
            raise ValueError("Enrollment action is not applicable.")
        self._save("enrollments.json", self.enrollments)
        self._record(user, "manage_enrollment", True, f"{action}:{student_id}/{course_id}")
        return True

    def _save(self, filename, records):
        with open(self.data_dir / filename, "w", encoding="utf-8") as file:
            json.dump(records, file, indent=2)
