from flask import Flask, render_template, request, redirect, url_for, session, flash
import psycopg2
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from datetime import datetime
from flask_wtf import CSRFProtect, FlaskForm
from flask_wtf.csrf import generate_csrf
from wtforms import StringField, IntegerField, DateField, SubmitField
from wtforms.validators import DataRequired, Email, Optional

app = Flask(__name__)  # FIXED: __name__ not _name_
app.secret_key = 'your_secret_key_here'

csrf = CSRFProtect(app)  

# WTForms class for Edit Profile
class EditProfileForm(FlaskForm):
    email = StringField("Email", validators=[DataRequired(), Email()])
    age = IntegerField("Age", validators=[Optional()])
    dob = DateField("Date of Birth", format='%Y-%m-%d', validators=[Optional()])
    college = StringField("College", validators=[Optional()])
    submit = SubmitField("Save Changes")

@app.context_processor
def inject_csrf_token():
    return dict(csrf_token=generate_csrf)

@app.context_processor
def inject_user():
    if 'user_id' in session:
        return dict(current_user={
            'id': session['user_id'],
            'fullname': session.get('fullname'),
            'email': session.get('email'),
            'is_authenticated': True
        })
    return dict(current_user={'is_authenticated': False})

def get_db_connection():
    return psycopg2.connect(
        host='localhost',
        dbname='learnpath',
        user='postgres',
        password='janani14'
    )

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash("Please log in to access this page.", "warning")
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# ----------- ROUTES ------------

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/about')
def about():
    return render_template('about.html')

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        fullname = request.form['fullname']
        email = request.form['email']
        password = request.form['password']
        age = request.form.get('age') or None
        dob = request.form.get('dob') or None
        college = request.form.get('college') or None

        hashed_password = generate_password_hash(password)

        try:
            conn = get_db_connection()
            cur = conn.cursor()
            cur.execute("SELECT id FROM users WHERE email = %s", (email,))
            if cur.fetchone():
                flash("Email already registered.", "danger")
                return redirect(url_for('signup'))

            cur.execute("""
                INSERT INTO users (fullname, email, password_hash, age, dob, college)
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (fullname, email, hashed_password, age, dob, college))
            conn.commit()
            flash("Registration successful. Please log in.", "success")
            return redirect(url_for('login'))
        except Exception as e:
            flash(f"Error during registration: {e}", "danger")
        finally:
            cur.close()
            conn.close()
    return render_template('signup.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        entered_email = request.form['email']
        entered_password = request.form['password']

        try:
            conn = get_db_connection()
            cur = conn.cursor()
            cur.execute("SELECT id, fullname, email, password_hash FROM users WHERE email = %s", (entered_email,))
            user = cur.fetchone()
            if user and check_password_hash(user[3], entered_password):
                session['user_id'] = user[0]
                session['fullname'] = user[1]
                session['email'] = user[2]
                flash("Logged in successfully.", "success")
                return redirect(url_for('dashboard'))
            flash("Invalid email or password.", "danger")
        except Exception as e:
            flash(f"Login error: {e}", "danger")
        finally:
            cur.close()
            conn.close()
    return render_template('login.html')

@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html', user={
        'username': session['fullname'],
        'email': session['email']
    })

@app.route('/profile')
@login_required
def profile():
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute('SELECT fullname, email, age, dob, college FROM users WHERE id = %s', (session['user_id'],))
        row = cur.fetchone()
        if not row:
            flash("User not found.", "danger")
            return redirect(url_for('login'))
        user = {
            'fullname': row[0],
            'email': row[1],
            'age': row[2],
            'dob': row[3].isoformat() if row[3] else '',
            'college': row[4] or ''
        }
        return render_template('profile.html', user=user)
    finally:
        cur.close()
        conn.close()

@app.route('/profile/edit', methods=['GET', 'POST'])
@login_required
def edit_profile():
    form = EditProfileForm()

    try:
        conn = get_db_connection()
        cur = conn.cursor()

        if request.method == 'GET':
            cur.execute('SELECT email, age, dob, college FROM users WHERE id = %s', (session['user_id'],))
            row = cur.fetchone()
            if row:
                form.email.data = row[0]
                form.age.data = row[1]
                form.dob.data = row[2]
                form.college.data = row[3] or ''
            else:
                flash("User not found.", "danger")
                return redirect(url_for('dashboard'))

        if form.validate_on_submit():
            new_email = form.email.data
            new_age = form.age.data
            new_dob = form.dob.data
            new_college = form.college.data or ''

            cur.execute('SELECT id FROM users WHERE email = %s AND id != %s', (new_email, session['user_id']))
            if cur.fetchone():
                flash("Email is already used by another account.", "danger")
                return redirect(url_for('edit_profile'))

            cur.execute("""
                UPDATE users SET email=%s, age=%s, dob=%s, college=%s WHERE id=%s
            """, (new_email, new_age, new_dob, new_college, session['user_id']))
            conn.commit()

            session['email'] = new_email
            flash("Profile updated successfully.", "success")
            return redirect(url_for('profile'))

        return render_template('edit_profile.html', form=form)
    finally:
        cur.close()
        conn.close()

@app.route('/courses', methods=['GET', 'POST'])
def courses():
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        if request.method == 'POST':
            title = request.form['title']
            description = request.form.get('description') or ''
            instructor = request.form['instructor']
            duration = request.form.get('duration') or ''
            link = request.form.get('link') or ''
            thumbnail = request.form.get('thumbnail') or ''

            if not title or not instructor:
                flash("Title and Instructor are required.", "danger")
            else:
                cur.execute("""
                    INSERT INTO courses (title, description, instructor, duration, link, thumbnail)
                    VALUES (%s, %s, %s, %s, %s, %s)
                """, (title, description, instructor, duration, link, thumbnail))
                conn.commit()
                flash("Course added successfully!", "success")

        cur.execute("SELECT id, title, description, instructor, duration, link, thumbnail FROM courses ORDER BY title")
        courses = cur.fetchall()
        return render_template('courses.html', courses=courses)
    except Exception as e:
        flash(f"Error loading courses: {e}", "danger")
        return render_template('courses.html', courses=[])
    finally:
        cur.close()
        conn.close()

@app.route('/register_course', methods=['POST'])
@login_required
def register_course():
    course_id = request.form.get('course_id')
    conn = None
    cur = None
    try:
        course_id = int(course_id)
        conn = get_db_connection()
        cur = conn.cursor()

        cur.execute("SELECT id FROM courses WHERE id = %s", (course_id,))
        if not cur.fetchone():
            flash("Course not found.", "danger")
            return redirect(url_for('courses'))

        cur.execute("""
            INSERT INTO registrations (user_id, course_id, registration_date)
            VALUES (%s, %s, NOW())
            ON CONFLICT (user_id, course_id) DO NOTHING
        """, (session['user_id'], course_id))
        conn.commit()
        flash("Course registered successfully.", "success")
        return redirect(url_for('my_courses'))
    except Exception as e:
        flash(f"Failed to register: {e}", "danger")
    finally:
        if cur:
            cur.close()
        if conn:
            conn.close()
    return redirect(url_for('courses'))

@app.route('/my_courses')
@login_required
def my_courses():
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute('''
            SELECT c.id, c.title, c.description, c.instructor, c.duration, c.link, r.registration_date
            FROM courses c
            JOIN registrations r ON c.id = r.course_id
            WHERE r.user_id = %s
            ORDER BY r.registration_date DESC
        ''', (session['user_id'],))
        courses = cur.fetchall()
        return render_template('my_courses.html', courses=courses)
    finally:
        cur.close()
        conn.close()

@app.route('/recommended_courses')
@login_required
def recommended_courses():
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT id, title, description FROM courses ORDER BY RANDOM() LIMIT 5")
        courses = cur.fetchall()
        return render_template('recommended_courses.html', courses=courses)
    finally:
        cur.close()
        conn.close()

@app.route('/customer_activities')
@login_required
def customer_activities():
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute('''
            SELECT c.id, c.title, c.description, c.instructor, p.progress_percent, p.last_accessed
            FROM courses c
            JOIN progress p ON c.id = p.course_id
            WHERE p.user_id = %s
            ORDER BY p.last_accessed DESC
        ''', (session['user_id'],))
        activities = cur.fetchall()
        return render_template('customer_activities.html', activities=activities)
    finally:
        cur.close()
        conn.close()

@app.route('/logout')
@login_required
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for('login'))

@app.route('/htmlearn')
@login_required
def html_learning():  
    return render_template('htmlearn.html')

if __name__ == '__main__':
    app.run(debug=True)
