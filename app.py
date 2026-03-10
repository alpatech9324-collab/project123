import os
from datetime import datetime
from flask import (
    Flask, render_template, request, redirect, url_for, flash, session, jsonify
)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash

# -----------------------
# Configuration
# -----------------------
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

ALLOWED_IMAGE_EXT = {"png", "jpg", "jpeg", "gif", "webp"}
ALLOWED_PDF_EXT = {"pdf"}

app = Flask(__name__)
app.config["SECRET_KEY"] = "change-this-secret-in-production"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + os.path.join(BASE_DIR, "localink.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

db = SQLAlchemy(app)

# -----------------------
# Models
# -----------------------
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(120), nullable=False, unique=True)
    email = db.Column(db.String(200), unique=True)
    phone = db.Column(db.String(50))
    password_hash = db.Column(db.String(200))
    role = db.Column(db.String(20), nullable=False)  # 'Employer' or 'Helper'

    experience = db.Column(db.String(300))
    last_job = db.Column(db.String(300))
    availability = db.Column(db.String(100))
    work_detail = db.Column(db.Text)
    profile_photo = db.Column(db.String(300))
    resume_pdf = db.Column(db.String(300))

    def set_password(self, raw):
        self.password_hash = generate_password_hash(raw)

    def check_password(self, raw):
        return check_password_hash(self.password_hash or "", raw)


class Job(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    employer_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    pay = db.Column(db.String(100))
    duration = db.Column(db.String(100))
    duration_minutes = db.Column(db.Integer)
    start_datetime = db.Column(db.DateTime)
    end_datetime = db.Column(db.DateTime)
    address = db.Column(db.String(300))
    photo = db.Column(db.String(300))
    pdf = db.Column(db.String(300))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    employer = db.relationship("User", backref="jobs")


class Application(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    job_id = db.Column(db.Integer, db.ForeignKey("job.id"), nullable=False)
    helper_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    applied_at = db.Column(db.DateTime, default=datetime.utcnow)

    job = db.relationship("Job", backref="applications")
    helper = db.relationship("User", backref="applications")


class Message(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    receiver_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    content = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    sender = db.relationship("User", foreign_keys=[sender_id])
    receiver = db.relationship("User", foreign_keys=[receiver_id])


# -----------------------
# Helpers
# -----------------------
def allowed_file(filename, allowed_set):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in allowed_set

def save_upload(file_storage, allowed_set):
    if not file_storage:
        return None
    filename = secure_filename(file_storage.filename)
    if filename == "":
        return None
    if not allowed_file(filename, allowed_set):
        return None
    dest = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    if os.path.exists(dest):
        name, ext = os.path.splitext(filename)
        filename = f"{name}_{int(datetime.utcnow().timestamp())}{ext}"
        dest = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    file_storage.save(dest)
    return filename

@app.context_processor
def inject_current_user():
    user = None
    if session.get("user_id"):
        user = User.query.get(session["user_id"])
    return {"current_user": user}

def login_user(user):
    session["user_id"] = user.id
    # Normalize role to canonical values
    session["role"] = "Employer" if (user.role or "").strip().lower() == "employer" else "Helper"

def logout_user():
    session.pop("user_id", None)
    session.pop("role", None)

def require_role(expected):
    """Return None if OK, otherwise a redirect response."""
    if not session.get("user_id") or session.get("role") != expected:
        flash(f"{expected} access only.")
        return redirect(url_for("login"))
    return None


# -----------------------
# Routes
# -----------------------
@app.route("/")
def home():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        role_raw = (request.form.get("role") or "").strip().lower()
        role = "Employer" if role_raw == "employer" else "Helper" if role_raw == "helper" else None
        username = request.form.get("username")
        email = request.form.get("email")
        phone = request.form.get("phone")
        password = request.form.get("password")

        if not username or not password or not role:
            flash("Please fill required fields and choose a valid role.")
            return redirect(url_for("register"))

        if User.query.filter((User.username == username) | (User.email == email)).first():
            flash("Username or email already exists.")
            return redirect(url_for("register"))

        u = User(username=username, email=email, phone=phone, role=role)
        u.set_password(password)
        db.session.add(u)
        db.session.commit()
        login_user(u)
        flash("Registration successful.")
        return redirect(url_for("employer_dashboard") if role == "Employer" else url_for("helper_dashboard"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        user = User.query.filter_by(username=username).first()
        if not user or not user.check_password(password):
            flash("Invalid credentials.")
            return redirect(url_for("login"))
        login_user(user)
        flash("Logged in successfully.")
        return redirect(url_for("employer_dashboard") if session.get("role") == "Employer" else url_for("helper_dashboard"))
    return render_template("login.html")


@app.route("/logout")
def logout():
    logout_user()
    flash("Logged out.")
    return redirect(url_for("home"))


@app.route("/reset_password", methods=["GET", "POST"])
def reset_password():
    if request.method == "POST":
        email = request.form.get("email")
        flash("If that email exists, a reset link has been (simulated) sent.")
        return redirect(url_for("login"))
    # your template file is named rest_password.html
    return render_template("rest_password.html")


# -----------------------
# Employer: Post / Edit / Delete Jobs
# -----------------------
@app.route("/employer/dashboard")
def employer_dashboard():
    err = require_role("Employer")
    if err:
        return err
    jobs = Job.query.filter_by(employer_id=session["user_id"]).order_by(Job.created_at.desc()).all()
    return render_template("employer_dashboard.html", jobs=jobs)


@app.route("/jobs/post", methods=["GET", "POST"])
def post_job():
    err = require_role("Employer")
    if err:
        return err
    if request.method == "POST":
        title = request.form.get("title")
        description = request.form.get("description")
        pay = request.form.get("pay")
        duration = request.form.get("duration")
        duration_minutes = request.form.get("duration_minutes")
        address = request.form.get("address")
        start_dt = request.form.get("start_datetime")
        end_dt = request.form.get("end_datetime")

        job_photo = request.files.get("jobPhoto")
        job_pdf = request.files.get("jobPdf")

        photo_filename = save_upload(job_photo, ALLOWED_IMAGE_EXT) if job_photo else None
        pdf_filename = save_upload(job_pdf, ALLOWED_PDF_EXT) if job_pdf else None

        jd = Job(
            employer_id=session["user_id"],
            title=title,
            description=description,
            pay=pay,
            duration=duration,
            duration_minutes=int(duration_minutes) if duration_minutes else None,
            address=address,
            photo=photo_filename,
            pdf=pdf_filename,
        )
        if start_dt:
            try:
                jd.start_datetime = datetime.fromisoformat(start_dt)
            except Exception:
                jd.start_datetime = None
        if end_dt:
            try:
                jd.end_datetime = datetime.fromisoformat(end_dt)
            except Exception:
                jd.end_datetime = None

        db.session.add(jd)
        db.session.commit()
        flash("Job posted.")
        return redirect(url_for("employer_dashboard"))
    return render_template("post_job.html", job=None)


@app.route("/jobs/<int:job_id>/edit", methods=["GET", "POST"])
def edit_job(job_id):
    job = Job.query.get_or_404(job_id)
    if not session.get("user_id") or session.get("role") != "Employer" or job.employer_id != session["user_id"]:
        flash("Not authorized.")
        return redirect(url_for("home"))
    if request.method == "POST":
        job.title = request.form.get("title")
        job.description = request.form.get("description")
        job.pay = request.form.get("pay")
        job.duration = request.form.get("duration")
        dm = request.form.get("duration_minutes")
        job.duration_minutes = int(dm) if dm else None
        job.address = request.form.get("address")

        start_dt = request.form.get("start_datetime")
        end_dt = request.form.get("end_datetime")
        if start_dt:
            try:
                job.start_datetime = datetime.fromisoformat(start_dt)
            except Exception:
                job.start_datetime = None
        else:
            job.start_datetime = None
        if end_dt:
            try:
                job.end_datetime = datetime.fromisoformat(end_dt)
            except Exception:
                job.end_datetime = None
        else:
            job.end_datetime = None

        job_photo = request.files.get("jobPhoto")
        job_pdf = request.files.get("jobPdf")
        if job_photo:
            fn = save_upload(job_photo, ALLOWED_IMAGE_EXT)
            if fn:
                job.photo = fn
        if job_pdf:
            fn = save_upload(job_pdf, ALLOWED_PDF_EXT)
            if fn:
                job.pdf = fn

        db.session.commit()
        flash("Job updated.")
        return redirect(url_for("employer_dashboard"))
    return render_template("post_job.html", job=job)


@app.route("/jobs/<int:job_id>/delete", methods=["POST"])
def delete_job(job_id):
    job = Job.query.get_or_404(job_id)
    if not session.get("user_id") or session.get("role") != "Employer" or job.employer_id != session["user_id"]:
        flash("Not authorized.")
        return redirect(url_for("home"))
    db.session.delete(job)
    db.session.commit()
    flash("Job deleted.")
    return redirect(url_for("employer_dashboard"))


# -----------------------
# Job browsing & details
# -----------------------
@app.route("/jobs")
def search_jobs():
    jobs = Job.query.order_by(Job.created_at.desc()).all()
    return render_template("search_jobs.html", jobs=jobs)


@app.route("/jobs/<int:job_id>")
def job_details(job_id):
    job = Job.query.get_or_404(job_id)
    return render_template("job_details.html", job=job)


# -----------------------
# Applications
# -----------------------
@app.route("/jobs/<int:job_id>/apply", methods=["POST"])
def apply_job(job_id):
    if not session.get("user_id") or session.get("role") != "Helper":
        flash("Only helpers can apply.")
        return redirect(url_for("login"))
    job = Job.query.get_or_404(job_id)
    existing = Application.query.filter_by(job_id=job_id, helper_id=session["user_id"]).first()
    if existing:
        flash("You already applied.")
        return redirect(url_for("job_details", job_id=job_id))
    app_record = Application(job_id=job_id, helper_id=session["user_id"])
    db.session.add(app_record)
    db.session.commit()
    flash("Application submitted.")
    return redirect(url_for("job_details", job_id=job_id))


@app.route("/jobs/<int:job_id>/applicants")
def view_applicants(job_id):
    job = Job.query.get_or_404(job_id)
    if not session.get("user_id") or session.get("role") != "Employer" or job.employer_id != session["user_id"]:
        flash("Not authorized.")
        return redirect(url_for("home"))
    applications = Application.query.filter_by(job_id=job_id).order_by(Application.applied_at.desc()).all()
    helpers = [User.query.get(app.helper_id) for app in applications]
    # your template name is applicants.html
    return render_template("applicants.html", helpers=helpers, job=job)


# -----------------------
# Helper profile & dashboard
# -----------------------
@app.route("/helpers/dashboard")
def helper_dashboard():
    err = require_role("Helper")
    if err:
        return err
    applications = Application.query.filter_by(helper_id=session["user_id"]).order_by(Application.applied_at.desc()).all()
    applications_with_jobs = [{"application": app, "job": Job.query.get(app.job_id)} for app in applications]
    return render_template("helper_dashboard.html", applications_with_jobs=applications_with_jobs)


@app.route("/helpers/profile", methods=["GET", "POST"])
def helper_profile():
    err = require_role("Helper")
    if err:
        return err
    user = User.query.get(session["user_id"])
    if request.method == "POST":
        user.experience = request.form.get("experience")
        user.last_job = request.form.get("last_job")
        user.availability = request.form.get("availability")
        user.work_detail = request.form.get("work_detail")
        user.phone = request.form.get("phone")
        user.email = request.form.get("email")

        profile_photo = request.files.get("profilePhoto")
        resume_pdf = request.files.get("resumePdf")
        if profile_photo:
            fn = save_upload(profile_photo, ALLOWED_IMAGE_EXT)
            if fn:
                user.profile_photo = fn
        if resume_pdf:
            fn = save_upload(resume_pdf, ALLOWED_PDF_EXT)
            if fn:
                user.resume_pdf = fn

        db.session.commit()
        flash("Profile updated.")
        return redirect(url_for("helper_profile"))
    return render_template("helper_profile.html", user=user)


@app.route("/helpers/<int:helper_id>")
def view_helper_profile(helper_id):
    user = User.query.get_or_404(helper_id)
    # your template name is view_profile.html
    return render_template("view_profile.html", user=user)


# -----------------------
# Chat
# -----------------------
@app.route("/chat")
def chat_list():
    if not session.get("user_id"):
        flash("Please login to use chat.")
        return redirect(url_for("login"))
    me = User.query.get(session["user_id"])
    users = User.query.filter(User.id != me.id).all()
    return render_template("chat_list.html", users=users, me=me)


@app.route("/chat/room/<int:other_id>")
def chat_room(other_id):
    if not session.get("user_id"):
        flash("Please login to use chat.")
        return redirect(url_for("login"))
    me = User.query.get(session["user_id"])
    other = User.query.get_or_404(other_id)
    return render_template("chat_room.html", me=me, other=other)


@app.route("/chat/messages/<int:other_id>")
def chat_messages(other_id):
    if not session.get("user_id"):
        return jsonify([]), 401
    me_id = session["user_id"]
    msgs = Message.query.filter(
        ((Message.sender_id == me_id) & (Message.receiver_id == other_id)) |
        ((Message.sender_id == other_id) & (Message.receiver_id == me_id))
    ).order_by(Message.timestamp.asc()).all()
    out = []
    for m in msgs:
        out.append({
            "id": m.id,
            "sender_id": m.sender_id,
            "receiver_id": m.receiver_id,
            "content": m.content,
            "timestamp": m.timestamp.isoformat()
        })
    return jsonify(out)


@app.route("/chat/send", methods=["POST"])
def chat_send():
    if not session.get("user_id"):
        return jsonify({"success": False, "error": "Not authenticated"}), 401
    sender_id = session["user_id"]
    receiver_id = request.form.get("receiver_id") or request.form.get("other_id")
    content = request.form.get("content")
    try:
        receiver_id = int(receiver_id)
    except Exception:
        return jsonify({"success": False, "error": "Invalid receiver"}), 400
    if not content or not content.strip():
        return jsonify({"success": False, "error": "Empty message"}), 400
    if not User.query.get(receiver_id):
        return jsonify({"success": False, "error": "Receiver not found"}), 404
    m = Message(sender_id=sender_id, receiver_id=receiver_id, content=content.strip())
    db.session.add(m)
    db.session.commit()
    return jsonify({"success": True})


@app.route("/chat/delete/<int:message_id>", methods=["POST"])
def chat_delete_message(message_id):
    if not session.get("user_id"):
        return jsonify({"success": False, "error": "Not authenticated"}), 401
    me = session["user_id"]
    m = Message.query.get_or_404(message_id)
    if m.sender_id != me and m.receiver_id != me:
        return jsonify({"success": False, "error": "Not authorized"}), 403
    db.session.delete(m)
    db.session.commit()
    return jsonify({"success": True})


@app.route("/chat/delete_conversation/<int:other_id>", methods=["POST"])
def chat_delete_conversation(other_id):
    if not session.get("user_id"):
        return jsonify({"success": False, "error": "Not authenticated"}), 401
    me = session["user_id"]
    msgs = Message.query.filter(
        ((Message.sender_id == me) & (Message.receiver_id == other_id)) |
        ((Message.sender_id == other_id) & (Message.receiver_id == me))
    ).all()
    for m in msgs:
        db.session.delete(m)
    db.session.commit()
    return jsonify({"success": True})


# -----------------------
# Utility: create DB
# -----------------------
@app.cli.command("initdb")
def initdb():
    """Initialize the database (flask --app app.py initdb)."""
    with app.app_context():
        db.create_all()
    print("Database initialized.")


# -----------------------
# Run
# -----------------------
if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True, host="0.0.0.0", port=5000)