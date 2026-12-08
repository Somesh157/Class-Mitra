-- Steach production starting point (PostgreSQL).
-- Apply school-scoped authorization and RLS policies before exposing these
-- tables through an API. Never rely on client-side school/teacher filtering.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE schools (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  country_code CHAR(2),
  default_locale TEXT NOT NULL DEFAULT 'en',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE app_users (
  id UUID PRIMARY KEY,
  email TEXT UNIQUE,
  phone_e164 TEXT UNIQUE,
  display_name TEXT NOT NULL,
  preferred_locale TEXT NOT NULL DEFAULT 'en',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (email IS NOT NULL OR phone_e164 IS NOT NULL)
);

CREATE TABLE teacher_profiles (
  user_id UUID PRIMARY KEY REFERENCES app_users(id) ON DELETE CASCADE,
  school_id UUID NOT NULL REFERENCES schools(id) ON DELETE RESTRICT,
  job_title TEXT,
  active BOOLEAN NOT NULL DEFAULT true
);

CREATE TABLE classrooms (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  school_id UUID NOT NULL REFERENCES schools(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  grade_level TEXT NOT NULL,
  section TEXT NOT NULL,
  subject TEXT NOT NULL,
  academic_year TEXT NOT NULL,
  teacher_id UUID NOT NULL REFERENCES teacher_profiles(user_id) ON DELETE RESTRICT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (school_id, grade_level, section, subject, academic_year)
);

CREATE INDEX classrooms_teacher_idx ON classrooms (teacher_id, academic_year);

CREATE TABLE students (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  school_id UUID NOT NULL REFERENCES schools(id) ON DELETE CASCADE,
  local_student_number TEXT,
  display_name TEXT NOT NULL,
  photo_storage_key TEXT,
  active BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (school_id, local_student_number)
);

CREATE TABLE classroom_memberships (
  classroom_id UUID NOT NULL REFERENCES classrooms(id) ON DELETE CASCADE,
  student_id UUID NOT NULL REFERENCES students(id) ON DELETE CASCADE,
  enrolled_at DATE NOT NULL DEFAULT CURRENT_DATE,
  withdrawn_at DATE,
  PRIMARY KEY (classroom_id, student_id),
  CHECK (withdrawn_at IS NULL OR withdrawn_at >= enrolled_at)
);

CREATE TABLE parent_contacts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  school_id UUID NOT NULL REFERENCES schools(id) ON DELETE CASCADE,
  display_name TEXT NOT NULL,
  phone_e164 TEXT,
  email TEXT,
  preferred_locale TEXT NOT NULL DEFAULT 'en',
  consent_recorded_at TIMESTAMPTZ,
  CHECK (phone_e164 IS NOT NULL OR email IS NOT NULL)
);

CREATE TABLE student_parent_contacts (
  student_id UUID NOT NULL REFERENCES students(id) ON DELETE CASCADE,
  parent_contact_id UUID NOT NULL REFERENCES parent_contacts(id) ON DELETE CASCADE,
  relationship TEXT,
  PRIMARY KEY (student_id, parent_contact_id)
);

CREATE TABLE attendance_records (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  classroom_id UUID NOT NULL REFERENCES classrooms(id) ON DELETE CASCADE,
  student_id UUID NOT NULL REFERENCES students(id) ON DELETE CASCADE,
  attendance_date DATE NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('present', 'absent', 'late')),
  recorded_by UUID NOT NULL REFERENCES teacher_profiles(user_id) ON DELETE RESTRICT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (classroom_id, student_id, attendance_date)
);

CREATE INDEX attendance_class_date_idx
  ON attendance_records (classroom_id, attendance_date);

CREATE TABLE assessments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  classroom_id UUID NOT NULL REFERENCES classrooms(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  assessment_date DATE,
  max_score NUMERIC(7, 2) NOT NULL CHECK (max_score > 0),
  created_by UUID NOT NULL REFERENCES teacher_profiles(user_id) ON DELETE RESTRICT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE assessment_marks (
  assessment_id UUID NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
  student_id UUID NOT NULL REFERENCES students(id) ON DELETE CASCADE,
  score NUMERIC(7, 2) NOT NULL CHECK (score >= 0),
  feedback TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (assessment_id, student_id)
);

CREATE TABLE parent_messages (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  school_id UUID NOT NULL REFERENCES schools(id) ON DELETE CASCADE,
  classroom_id UUID REFERENCES classrooms(id) ON DELETE SET NULL,
  student_id UUID REFERENCES students(id) ON DELETE SET NULL,
  recipient_contact_id UUID REFERENCES parent_contacts(id) ON DELETE SET NULL,
  sender_id UUID NOT NULL REFERENCES teacher_profiles(user_id) ON DELETE RESTRICT,
  message_kind TEXT NOT NULL CHECK (message_kind IN ('announcement', 'individual')),
  body TEXT NOT NULL,
  delivery_status TEXT NOT NULL DEFAULT 'draft'
    CHECK (delivery_status IN ('draft', 'queued', 'sent', 'delivered', 'failed')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (classroom_id IS NOT NULL OR recipient_contact_id IS NOT NULL)
);

CREATE INDEX parent_messages_school_created_idx
  ON parent_messages (school_id, created_at DESC);

CREATE TABLE teacher_notes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  school_id UUID NOT NULL REFERENCES schools(id) ON DELETE CASCADE,
  teacher_id UUID NOT NULL REFERENCES teacher_profiles(user_id) ON DELETE CASCADE,
  student_id UUID REFERENCES students(id) ON DELETE SET NULL,
  body TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX teacher_notes_owner_created_idx
  ON teacher_notes (teacher_id, created_at DESC);

-- Follow-up tables for lesson plans, homework, submissions, behavior notes,
-- timetable events, and report snapshots should use the same school-scoped
-- ownership model, audit timestamps, and authorization policy.
