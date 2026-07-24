import sqlite3
import random
import string
import os
import re
from datetime import datetime, timedelta
from functools import wraps
import bcrypt

from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify
from flask_mail import Mail, Message

app = Flask(__name__)
app.secret_key = "tailoring_management_system_secret_2024"


# ─────────────────────────────────────────────────────────────────
# MAIL CONFIGURATION
# ─────────────────────────────────────────────────────────────────
app.config['MAIL_SERVER']         = 'smtp.gmail.com'
app.config['MAIL_PORT']           = 587
app.config['MAIL_USE_TLS']        = True
app.config['MAIL_USERNAME']       = 'your_gmail@gmail.com'    
app.config['MAIL_PASSWORD']       = 'xxxx xxxx xxxx xxxx'     
app.config['MAIL_DEFAULT_SENDER'] = ('Tailoring Management System ERP', 'your_gmail@gmail.com')

mail = Mail(app)

# ─────────────────────────────────────────────────────────────────
# DATABASE ARCHITECTURE SETUP
# ─────────────────────────────────────────────────────────────────
OWNERS_DB = "tailoring_management_system_owners.db"

def get_owners_db():
    conn = sqlite3.connect(OWNERS_DB)
    conn.row_factory = sqlite3.Row
    return conn

def get_db_connection():
    """Uses owner's private isolated DB from session; defaults to sandbox filename if unauthenticated."""
    db_name = session.get('owner_db', 'tailoring_management_system_erp.db')
    conn = sqlite3.connect(db_name)
    conn.row_factory = sqlite3.Row
    return conn

def setup_owners_db():
    """Creates the central orchestration tables for multi-tenant accounts and temporary tokens."""
    conn = get_owners_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS Owners (
            OwnerID    INTEGER PRIMARY KEY AUTOINCREMENT,
            Name       TEXT    NOT NULL,
            Mobile     TEXT    UNIQUE NOT NULL,
            Email      TEXT    UNIQUE NOT NULL,
            ShopName   TEXT    NOT NULL,
            Address    TEXT    NOT NULL DEFAULT '',
            Password   TEXT    NOT NULL,
            CreatedAt  TEXT    DEFAULT (datetime('now')),
            IsActive   INTEGER DEFAULT 1
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS OTP_Requests (
            ID         INTEGER PRIMARY KEY AUTOINCREMENT,
            Email      TEXT    NOT NULL,
            OTP        TEXT    NOT NULL,
            ExpiresAt  TEXT    NOT NULL,
            Used       INTEGER DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()

def migrate_owners_db():
    """Safely injects the Address row into existing deployments without throwing table collision exceptions."""
    conn = get_owners_db()
    try:
        conn.execute("ALTER TABLE Owners ADD COLUMN Address TEXT NOT NULL DEFAULT ''")
        conn.commit()
    except sqlite3.OperationalError:
        pass
    conn.close()

def setup_shop_db(owner_id):
    """Dynamically spawns/migrates isolated internal databases for new registered entities."""
    db_name = f"shop_{owner_id}.db"
    conn = sqlite3.connect(db_name)
    cursor = conn.cursor()
    
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS Customers (
            CustID INTEGER PRIMARY KEY AUTOINCREMENT,
            Date TEXT, Name TEXT, Mobile TEXT UNIQUE,
            Shirt_Data TEXT, Pant_Data TEXT, Suit_Data TEXT, Kurtha_Data TEXT, Extra_Data TEXT
        )""")
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS Bills (
            BillID INTEGER PRIMARY KEY AUTOINCREMENT,
            CustID INTEGER, Date TEXT, Delivery_Date TEXT, Bill_Book_No TEXT, Status TEXT,
            Shirt_Q INTEGER, Shirt_P REAL, Pant_Q INTEGER, Pant_P REAL,
            Suit_Q INTEGER, Suit_P REAL, Kurtha_Q INTEGER, Kurtha_P REAL,
            Total_Amount REAL, Paid_Amount REAL, Discount REAL DEFAULT 0, Balance_Due REAL,
            Cloth_Price REAL DEFAULT 0.0,
            FOREIGN KEY(CustID) REFERENCES Customers(CustID)
        )""")
        
    try:
        cursor.execute("ALTER TABLE Bills ADD COLUMN Cloth_Price REAL DEFAULT 0.0")
    except sqlite3.OperationalError:
        pass

    try:
        cursor.execute("ALTER TABLE Bills ADD COLUMN Discount REAL DEFAULT 0.0")
    except sqlite3.OperationalError:
        pass

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS Workers (
            WorkerID  INTEGER PRIMARY KEY AUTOINCREMENT,
            Name      TEXT    NOT NULL,
            Maker     TEXT    NOT NULL,
            Number    TEXT,
            CreatedAt TEXT    DEFAULT (datetime('now'))
        )""")
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS WorkerEntries (
            EntryID       INTEGER PRIMARY KEY AUTOINCREMENT,
            WorkerID      INTEGER NOT NULL,
            Date          TEXT,
            TotalItems    INTEGER DEFAULT 0,
            WorkedAmount  REAL    DEFAULT 0,
            AdvanceAmount REAL    DEFAULT 0,
            BalanceAmount REAL    DEFAULT 0,
            CreatedAt     TEXT    DEFAULT (datetime('now')),
            FOREIGN KEY(WorkerID) REFERENCES Workers(WorkerID)
        )""")
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS WorkerEntryLines (
            LineID   INTEGER PRIMARY KEY AUTOINCREMENT,
            EntryID  INTEGER NOT NULL,
            Maker    TEXT,
            CustID   TEXT,
            Items    INTEGER DEFAULT 0,
            Price    REAL    DEFAULT 0,
            Subtotal REAL    DEFAULT 0,
            FOREIGN KEY(EntryID) REFERENCES WorkerEntries(EntryID)
        )""")

    conn.commit()
    conn.close()

setup_owners_db()
migrate_owners_db()

from flask_jwt_extended import JWTManager
from flask_cors import CORS
from api_routes import api_bp, init_jwt

app.config['JWT_SECRET_KEY'] = 'change-this-to-something-random'
jwt = JWTManager(app)
CORS(app)
app.register_blueprint(api_bp, url_prefix='/api')
init_jwt(jwt)

# ─────────────────────────────────────────────────────────────────
# SECURITY & AUXILIARY HELPERS
# ─────────────────────────────────────────────────────────────────
def hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode(), bcrypt.gensalt()).decode()

def check_password(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode(), hashed.encode())

def generate_otp(length=6) -> str:
    return ''.join(random.choices(string.digits, k=length))

def validate_password(pwd: str) -> str | None:
    if len(pwd) < 8:
        return "Password must be at least 8 characters."
    if not re.search(r'[A-Z]', pwd):
        return "Password must contain at least one uppercase letter."
    if not re.search(r'[0-9]', pwd):
        return "Password must contain at least one number."
    if not re.search(r'[#@!$%^&*]', pwd):
        return "Password must contain at least one special character (#@!$%^&*)."
    return None

def mask_email(email: str) -> str:
    parts = email.split('@')
    name  = parts[0]
    masked = name[0] + '*' * max(1, len(name)-2) + name[-1] if len(name) > 2 else name[0] + '*'
    return masked + '@' + parts[1]

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'owner_id' not in session:
            flash("Please login to continue.", "error")
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

@app.context_processor
def inject_globals():
    if 'theme' not in session:
        session['theme'] = 'dark'
    return dict(
        current_theme   = session['theme'],
        shop_name       = session.get('shop_name', 'Tailoring Management System'),
        owner_name      = session.get('owner_name', ''),
        owner_mobile    = session.get('owner_mobile', ''),
        owner_address   = session.get('owner_address', ''),
        is_logged_in    = 'owner_id' in session or 'customer_id' in session,
        is_customer     = 'customer_id' in session
    )

# ─────────────────────────────────────────────────────────────────
# AUTHENTICATION ROUTING CORE
# ─────────────────────────────────────────────────────────────────
@app.route('/register', methods=['GET', 'POST'])
def register():
    if 'owner_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        name      = request.form.get('name',         '').strip()
        mobile    = request.form.get('mobile',       '').strip()
        email     = request.form.get('email',        '').strip().lower()
        shop_name = request.form.get('shop_name',    '').strip()
        address   = request.form.get('address',      '').strip()
        password  = request.form.get('password',     '')
        confirm   = request.form.get('confirm_password', '')

        if not all([name, mobile, email, shop_name, address, password]):
            flash("All fields are required.", "error")
            return redirect(url_for('register'))
        if not re.match(r'^[0-9]{10}$', mobile):
            flash("Enter a valid 10-digit mobile number.", "error")
            return redirect(url_for('register'))
        if password != confirm:
            flash("Passwords do not match.", "error")
            return redirect(url_for('register'))
        pwd_error = validate_password(password)
        if pwd_error:
            flash(pwd_error, "error")
            return redirect(url_for('register'))

        conn = get_owners_db()
        try:
            cursor = conn.execute(
                "INSERT INTO Owners (Name, Mobile, Email, ShopName, Address, Password) VALUES (?,?,?,?,?,?)",
                (name, mobile, email, shop_name, address, hash_password(password))
            )
            owner_id = cursor.lastrowid
            conn.commit()
            setup_shop_db(owner_id)
            flash(f"Account created! Welcome, {name}. Please login.", "success")
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash("Mobile number or email already registered.", "error")
            return redirect(url_for('register'))
        finally:
            conn.close()
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'owner_id' in session:
        return redirect(url_for('dashboard'))
    if 'customer_id' in session:
        return redirect(url_for('customer_dashboard'))

    if request.method == 'POST':
        login_type = request.form.get('login_type', 'owner')
        mobile     = request.form.get('mobile',   '').strip()
        password   = request.form.get('password', '').strip()

        if not mobile or not password:
            flash("All input fields are required.", "error")
            return redirect(url_for('login'))

        # ─── OWNER AUTH PIPELINE ───
        if login_type == 'owner':
            conn  = get_owners_db()
            owner = conn.execute("SELECT * FROM Owners WHERE Mobile=? AND IsActive=1", (mobile,)).fetchone()
            conn.close()

            if not owner or not check_password(password, owner['Password']):
                flash("Invalid mobile number or password.", "error")
                return redirect(url_for('login'))

            session['owner_id']      = owner['OwnerID']
            session['owner_name']    = owner['Name']
            session['shop_name']     = owner['ShopName']
            session['owner_mobile']  = owner['Mobile']
            session['owner_address'] = owner['Address']
            session['owner_db']      = f"shop_{owner['OwnerID']}.db"
            session['theme']         = 'dark'
            return redirect(url_for('dashboard'))

        # ─── CUSTOMER VIEW AUTH PIPELINE ───
        elif login_type == 'customer':
            selected_owner_id = request.form.get('owner_id')
            if not selected_owner_id:
                flash("Please select a tailoring shop to log in.", "error")
                return redirect(url_for('login'))

            if len(mobile) < 4 or password != mobile[-4:]:
                flash("Invalid customer configuration access code. Hint: Use the last 4 digits of your phone number.", "error")
                return redirect(url_for('login'))

            owners_conn = get_owners_db()
            owner = owners_conn.execute("SELECT OwnerID, ShopName FROM Owners WHERE OwnerID=? AND IsActive=1", (selected_owner_id,)).fetchone()
            owners_conn.close()

            if not owner:
                flash("Selected shop could not be found or is inactive.", "error")
                return redirect(url_for('login'))

            db_file = f"shop_{owner['OwnerID']}.db"
            if not os.path.exists(db_file):
                flash("Shop database is currently offline.", "error")
                return redirect(url_for('login'))

            conn = sqlite3.connect(db_file)
            conn.row_factory = sqlite3.Row
            target_customer = conn.execute("SELECT * FROM Customers WHERE Mobile=?", (mobile,)).fetchone()
            conn.close()

            if not target_customer:
                flash(f"No customer registration matched under {owner['ShopName']} for this mobile number.", "error")
                return redirect(url_for('login'))

            session['customer_id']   = target_customer['CustID']
            session['customer_name'] = target_customer['Name']
            session['customer_mob']  = target_customer['Mobile']
            session['customer_db']   = db_file
            session['shop_name']     = owner['ShopName']
            session['theme']         = 'dark'
            
            return redirect(url_for('customer_dashboard'))

    owners_conn = get_owners_db()
    shops_list = owners_conn.execute("SELECT OwnerID, ShopName FROM Owners WHERE IsActive=1 ORDER BY ShopName ASC").fetchall()
    owners_conn.close()

    return render_template('login.html', shops=shops_list)

@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if 'owner_id' in session:
        return redirect(url_for('dashboard'))

    # Default step value initialization
    step = 1
    email = ""
    masked_text = ""

    if request.method == 'POST':
        step = int(request.form.get('step', 1))
        email = request.form.get('email', '').strip().lower()

        # ─── STEP 1: VALIDATE EMAIL & DISPATCH OTP ───
        if step == 1:
            if not email:
                flash("Gmail address is required.", "error")
                return render_template('forgot_password.html', step=1)

            conn = get_owners_db()
            owner = conn.execute("SELECT Email FROM Owners WHERE Email=?", (email,)).fetchone()
            
            if not owner:
                conn.close()
                # Generic message to deter email enumeration attacks
                flash("If that email is registered, an OTP has been dispatched.", "info")
                return render_template('forgot_password.html', step=2, email=email, masked_email=mask_email(email))

            # Generate and archive OTP configuration properties
            otp_code = generate_otp()
            expires_at = (datetime.now() + timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S")

            conn.execute(
                "INSERT INTO OTP_Requests (Email, OTP, ExpiresAt) VALUES (?, ?, ?)",
                (email, otp_code, expires_at)
            )
            conn.commit()
            conn.close()

            # Execute transactional mail delivery processing
            try:
                msg = Message(
                    subject="Secure Password Reset Verification Pin",
                    recipients=[email]
                )
                msg.body = f"Your Verification OTP Token is: {otp_code}\nThis code expires in 10 minutes."
                mail.send(msg)
                flash("OTP token has been dispatched to your email address.", "success")
            except Exception as e:
                flash("Failed to send email. Check your SMTP configuration console.", "error")
                return render_template('forgot_password.html', step=1)

            return render_template('forgot_password.html', step=2, email=email, masked_email=mask_email(email))

        # ─── STEP 2: VERIFY SUBMITTED OTP ───
        elif step == 2:
            otp_input = request.form.get('otp_combined', '').strip()
            
            if not otp_input or len(otp_input) != 6:
                flash("Please enter a valid 6-digit verification code.", "error")
                return render_template('forgot_password.html', step=2, email=email, masked_email=mask_email(email))

            conn = get_owners_db()
            record = conn.execute(
                "SELECT * FROM OTP_Requests WHERE Email=? AND OTP=? AND Used=0 ORDER BY ID DESC LIMIT 1",
                (email, otp_input)
            )
            row = record.fetchone()

            if not row:
                conn.close()
                flash("Invalid OTP code matching index value.", "error")
                return render_template('forgot_password.html', step=2, email=email, masked_email=mask_email(email))

            expiry_time = datetime.strptime(row['ExpiresAt'], "%Y-%m-%d %H:%M:%S")
            if datetime.now() > expiry_time:
                conn.close()
                flash("Verification token lifetime expired. Please request a new code.", "error")
                return render_template('forgot_password.html', step=1)

            # Accept OTP validation parameter check
            conn.execute("UPDATE OTP_Requests SET Used=1 WHERE ID=?", (row['ID'],))
            conn.commit()
            conn.close()

            flash("Identity context verification verified successfully.", "success")
            return render_template('forgot_password.html', step=3, email=email)

        # ─── STEP 3: EXECUTE HASHED PASSWORD SAVE UPDATES ───
        elif step == 3:
            new_password = request.form.get('new_password', '')
            confirm_password = request.form.get('confirm_password', '')

            if new_password != confirm_password:
                flash("Passwords do not match.", "error")
                return render_template('forgot_password.html', step=3, email=email)

            pwd_error = validate_password(new_password)
            if pwd_error:
                flash(pwd_error, "error")
                return render_template('forgot_password.html', step=3, email=email)

            # Commit the secure, encrypted parameters directly to the centralized database architecture
            conn = get_owners_db()
            conn.execute(
                "UPDATE Owners SET Password=? WHERE Email=?",
                (hash_password(new_password), email)
            )
            conn.commit()
            conn.close()

            flash("Password updated successfully. Please log in using your new credentials.", "success")
            return redirect(url_for('login'))

    return render_template('forgot_password.html', step=1)

@app.route('/logout')
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for('login'))

# ─────────────────────────────────────────────────────────────────
# READ-ONLY CUSTOMER INTERFACES
# ─────────────────────────────────────────────────────────────────
@app.route('/customer/dashboard')
def customer_dashboard():
    if 'customer_id' not in session:
        flash("Unauthorized customer portal entry request.", "error")
        return redirect(url_for('login'))

    cust_id = session['customer_id']
    db_path = session['customer_db']

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    customer = conn.execute("SELECT * FROM Customers WHERE CustID=?", (cust_id,)).fetchone()
    bills = conn.execute("SELECT * FROM Bills WHERE CustID=? ORDER BY BillID DESC", (cust_id,)).fetchall()
    conn.close()

    return render_template('customer_dashboard.html', customer=customer, bills=bills)

@app.route('/customer/view-bill/<int:bill_id>')
def customer_view_bill(bill_id):
    if 'customer_id' not in session:
        flash("Unauthorized customer portal entry request.", "error")
        return redirect(url_for('login'))

    cust_id = session['customer_id']
    db_path = session['customer_db']

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    bill = conn.execute("SELECT * FROM Bills WHERE BillID=? AND CustID=?", (bill_id, cust_id)).fetchone()
    
    if not bill:
        conn.close()
        flash("The requested invoice record could not be verified.", "error")
        return redirect(url_for('customer_dashboard'))

    customer = conn.execute("SELECT * FROM Customers WHERE CustID=?", (cust_id,)).fetchone()
    conn.close()

    return render_template('customer_view_bill.html', bill=bill, customer=customer)

# ─────────────────────────────────────────────────────────────────
# CORE SYSTEM MANAGEMENT ROUTES
# ─────────────────────────────────────────────────────────────────
@app.route('/update-customer', methods=['POST'])
@login_required
def update_customer():
    c_id = request.form.get('cust_id')
    name = request.form.get('name')
    mobile = request.form.get('mobile')
    date = request.form.get('date')

    data = {k: ",".join([request.form.get(f"{k.lower()}_{i}", "") for i in range(12)]) for k in ["SHIRT", "PANT", "SUIT", "KURTHA", "EXTRA"]}
    conn = get_db_connection()
    conn.execute("""
    UPDATE Customers SET Date=?, Name=?, Mobile=?, Shirt_Data=?, Pant_Data=?, Suit_Data=?, Kurtha_Data=?, Extra_Data=?
    WHERE CustID=?""", (date, name, mobile, data["SHIRT"], data["PANT"], data["SUIT"], data["KURTHA"], data["EXTRA"], c_id))
    conn.commit()
    conn.close()
    flash("Customer profile updated successfully!", "success")
    return redirect(url_for('search', q=c_id))

@app.route('/')
@login_required
def dashboard():
    return render_template('dashboard.html')

@app.route('/toggle-theme')
def toggle_theme():
    session['theme'] = 'light' if session.get('theme') == 'dark' else 'dark'
    return redirect(request.referrer or url_for('dashboard'))

@app.route('/account-settings', methods=['GET', 'POST'])
@login_required
def account_settings():
    owner_id = session['owner_id']

    if request.method == 'POST':
        shop_name  = request.form.get('shop_name', '').strip()
        owner_name = request.form.get('owner_name', '').strip()
        address    = request.form.get('address', '').strip()
        mobile     = request.form.get('mobile', '').strip()

        current_password = request.form.get('current_password', '')
        old_password      = request.form.get('old_password', '').strip()
        new_password      = request.form.get('new_password', '').strip()
        confirm_password  = request.form.get('confirm_password', '').strip()

        if not all([shop_name, owner_name, address, mobile]):
            flash("All shop and owner fields are required.", "error")
            return redirect(url_for('account_settings'))
        if not re.match(r'^[0-9]{10}$', mobile):
            flash("Enter a valid 10-digit mobile number.", "error")
            return redirect(url_for('account_settings'))

        conn = get_owners_db()
        owner_row = conn.execute("SELECT * FROM Owners WHERE OwnerID=?", (owner_id,)).fetchone()
        if not owner_row:
            conn.close()
            flash("Account not found.", "error")
            return redirect(url_for('logout'))

        # ── Determine whether a password change was requested ──
        changing_password = bool(old_password or new_password or confirm_password)

        if changing_password:
            if not check_password(old_password, owner_row['Password']):
                conn.close()
                flash("Old password is incorrect.", "error")
                return redirect(url_for('account_settings'))
            if new_password != confirm_password:
                conn.close()
                flash("New password and confirmation do not match.", "error")
                return redirect(url_for('account_settings'))
            pwd_error = validate_password(new_password)
            if pwd_error:
                conn.close()
                flash(pwd_error, "error")
                return redirect(url_for('account_settings'))
        else:
            # Profile-only edit: require re-entering the current password
            # (supplied via the confirm-password modal on the frontend).
            if not current_password or not check_password(current_password, owner_row['Password']):
                conn.close()
                flash("Password confirmation failed. Changes were not saved.", "error")
                return redirect(url_for('account_settings'))

        try:
            if changing_password:
                conn.execute(
                    "UPDATE Owners SET ShopName=?, Name=?, Address=?, Mobile=?, Password=? WHERE OwnerID=?",
                    (shop_name, owner_name, address, mobile, hash_password(new_password), owner_id)
                )
            else:
                conn.execute(
                    "UPDATE Owners SET ShopName=?, Name=?, Address=?, Mobile=? WHERE OwnerID=?",
                    (shop_name, owner_name, address, mobile, owner_id)
                )
            conn.commit()
        except sqlite3.IntegrityError:
            conn.close()
            flash("That mobile number is already in use by another account.", "error")
            return redirect(url_for('account_settings'))
        conn.close()

        # Keep session values in sync so the rest of the app reflects the change immediately
        session['shop_name']     = shop_name
        session['owner_name']    = owner_name
        session['owner_address'] = address
        session['owner_mobile']  = mobile

        if changing_password:
            flash("Account details and password updated successfully.", "success")
        else:
            flash("Account details updated successfully.", "success")
        return redirect(url_for('account_settings'))

    conn = get_owners_db()
    owner = conn.execute("SELECT * FROM Owners WHERE OwnerID=?", (owner_id,)).fetchone()
    conn.close()
    return render_template('account_settings.html', owner=owner)

@app.route('/new-form', methods=['GET', 'POST'])
@login_required
def new_form():
    if request.method == 'POST':
        c_id = request.form.get('cust_id', '').strip()
        name = request.form.get('name', '').strip()
        mobile = request.form.get('mobile', '').strip()
        date = request.form.get('date', '').strip()

        if not name or not mobile:
            flash("Name and Mobile are required!", "error")
            return redirect(url_for('new_form'))

        data = {k: ",".join([request.form.get(f"{k.lower()}_{i}", "") for i in range(12)]) for k in ["SHIRT", "PANT", "SUIT", "KURTHA", "EXTRA"]}
        conn = get_db_connection()
        cursor = conn.cursor()
        try:
            if c_id:
                cursor.execute("INSERT INTO Customers (CustID, Date, Name, Mobile, Shirt_Data, Pant_Data, Suit_Data, Kurtha_Data, Extra_Data) VALUES (?,?,?,?,?,?,?,?,?)", (c_id, date, name, mobile, data["SHIRT"], data["PANT"], data["SUIT"], data["KURTHA"], data["EXTRA"]))
            else:
                cursor.execute("INSERT INTO Customers (Date, Name, Mobile, Shirt_Data, Pant_Data, Suit_Data, Kurtha_Data, Extra_Data) VALUES (?,?,?,?,?,?,?,?)", (date, name, mobile, data["SHIRT"], data["PANT"], data["SUIT"], data["KURTHA"], data["EXTRA"]))
                c_id = cursor.lastrowid
            conn.commit()
            return redirect(url_for('billing', cust_id=c_id))
        except sqlite3.IntegrityError:
            flash("Identity Conflict! Number already exists.", "error")
            return redirect(url_for('new_form'))
        finally:
            conn.close()
    return render_template('new_form.html', today=datetime.now().strftime("%d-%m-%Y"))

@app.route('/billing')
@login_required
def billing():
    cust_id = request.args.get('cust_id', '').strip()
    load_bill_id = request.args.get('load_bill_id', '').strip()
    customer, loaded_bill, all_bills, prev_balance = None, None, [], 0.0

    conn = get_db_connection()
    if cust_id:
        customer = conn.execute("SELECT CustID, Name, Mobile FROM Customers WHERE CustID=? OR Mobile=?", (cust_id, cust_id)).fetchone()
    if load_bill_id:
        loaded_bill = conn.execute("SELECT * FROM Bills WHERE BillID=?", (load_bill_id,)).fetchone()
        if loaded_bill and not customer:
            customer = conn.execute("SELECT CustID, Name, Mobile FROM Customers WHERE CustID=?", (loaded_bill['CustID'],)).fetchone()
    if customer:
        all_bills = conn.execute("SELECT * FROM Bills WHERE CustID=? ORDER BY BillID DESC", (customer['CustID'],)).fetchall()
        for b in all_bills:
            if loaded_bill and int(b['BillID']) == int(loaded_bill['BillID']): continue
            prev_balance += float(b['Balance_Due'] or 0.0)
    conn.close()
    return render_template('billing.html', customer=customer, prev_balance=prev_balance, today=datetime.now().strftime("%d-%m-%Y"), search_val=cust_id, all_bills=all_bills, loaded_bill=loaded_bill)

@app.route('/save-bill', methods=['POST'])
@login_required
def save_bill():
    cust_id = request.form.get('cust_id')
    if not cust_id: 
        return redirect(url_for('billing'))
    
    # ── Parse Item Quantities and Prices ──
    shirt_q  = int(request.form.get('shirt_q') or 0)
    shirt_p  = float(request.form.get('shirt_p') or 0)
    pant_q   = int(request.form.get('pant_q') or 0)
    pant_p   = float(request.form.get('pant_p') or 0)
    suit_q   = int(request.form.get('suit_q') or 0)
    suit_p   = float(request.form.get('suit_p') or 0)
    kurtha_q = int(request.form.get('kurtha_q') or 0)
    kurtha_p = float(request.form.get('kurtha_p') or 0)

    # ── Parse Additional Amounts ──
    cloth_price  = float(request.form.get('cloth_price') or 0)
    paid_amount  = float(request.form.get('paid_amount') or 0)
    discount     = float(request.form.get('discount_amount') or 0)

    # ── Server-Side Calculation Safeguard ──
    items_total  = (shirt_q * shirt_p) + (pant_q * pant_p) + (suit_q * suit_p) + (kurtha_q * kurtha_p)
    
    # Total Amount = Stitching/Items + Cloth Price
    total_amount = items_total + cloth_price

    # Pull client net balance due or calculate fallback
    net_balance_due = float(request.form.get('net_balance_due') or 0)

    conn = get_db_connection()
    conn.execute("""
        INSERT INTO Bills (
            CustID, Date, Delivery_Date, Bill_Book_No, Status, 
            Shirt_Q, Shirt_P, Pant_Q, Pant_P, Suit_Q, Suit_P, Kurtha_Q, Kurtha_P, 
            Total_Amount, Cloth_Price, Discount, Paid_Amount, Balance_Due
        )
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, (
        cust_id, 
        request.form.get('date'), 
        request.form.get('delivery_date'), 
        request.form.get('bill_book_no'), 
        request.form.get('status'),
        shirt_q, shirt_p, 
        pant_q, pant_p,
        suit_q, suit_p, 
        kurtha_q, kurtha_p,
        total_amount, 
        cloth_price, 
        discount, 
        paid_amount, 
        net_balance_due
    ))
    conn.commit()
    conn.close()
    
    return redirect(url_for('dashboard'))

@app.route('/update-bill', methods=['POST'])
@login_required
def update_bill():
    bill_id = request.form.get('bill_id')
    cust_id = request.form.get('cust_id')
    if not bill_id: return redirect(url_for('billing'))

    conn = get_db_connection()
    conn.execute("""
    UPDATE Bills SET Date=?, Delivery_Date=?, Bill_Book_No=?, Status=?, 
    Shirt_Q=?, Shirt_P=?, Pant_Q=?, Pant_P=?, Suit_Q=?, Suit_P=?, Kurtha_Q=?, Kurtha_P=?, 
    Total_Amount=?, Cloth_Price=?, Paid_Amount=?, Balance_Due=? WHERE BillID=? AND CustID=?""",
    (request.form.get('date'), request.form.get('delivery_date'), request.form.get('bill_book_no'), request.form.get('status'),
     int(request.form.get('shirt_q') or 0), float(request.form.get('shirt_p') or 0), int(request.form.get('pant_q') or 0), float(request.form.get('pant_p') or 0),
     int(request.form.get('suit_q') or 0), float(request.form.get('suit_p') or 0), int(request.form.get('kurtha_q') or 0), float(request.form.get('kurtha_p') or 0),
     float(request.form.get('current_total') or 0), float(request.form.get('cloth_price') or 0), float(request.form.get('paid_amount') or 0), float(request.form.get('net_balance_due') or 0), 
     bill_id, cust_id))
    conn.commit()
    conn.close()
    return redirect(url_for('dashboard'))

@app.route('/search')
@login_required
def search():
    query = request.args.get('q', '').strip()
    customer_match, customer_measurements, bills = None, {}, []
    if query:
        conn = get_db_connection()
        row = conn.execute("SELECT * FROM Customers WHERE CustID=? OR Mobile=? OR Name=?", (query, query, query)).fetchone()
        if row:
            customer_match = row
            for label, col in [("SHIRT", "Shirt_Data"), ("PANT", "Pant_Data"), ("SUIT", "Suit_Data"), ("KURTHA", "Kurtha_Data"), ("EXTRA", "Extra_Data")]:
                customer_measurements[label] = str(row[col] or "").split(',')
            bills = conn.execute("SELECT BillID, Date, Total_Amount, Balance_Due, Status FROM Bills WHERE CustID=?", (row['CustID'],)).fetchall()
        conn.close()
    return render_template('search.html', customer=customer_match, measurements=customer_measurements, bills=bills, query=query)

@app.route('/upload-bill-pdf/<cust_id>', methods=['POST'])
@login_required
def upload_bill_pdf(cust_id):
    try:
        # Pull the custom active shop name from the current session state
        active_shop_name = session.get('shop_name', 'Tailoring Management System')
        
        shirt_q = int(request.form.get('shirt_q') or 0)
        pant_q = int(request.form.get('pant_q') or 0)
        suit_q = int(request.form.get('suit_q') or 0)
        kurtha_q = int(request.form.get('kurtha_q') or 0)
        total_items = shirt_q + pant_q + suit_q + kurtha_q

        net_balance_due = float(request.form.get('balance_due') or 0.0)
        cust_name = request.form.get('cust_name', '').strip()
        status = request.form.get('status', 'Pending').strip()
        
        whatsapp_text = (
            "✨ *{}* ✨\n\n"
            "👤 *Cust ID:* #{}\n"
            "👤 *Name:* {}\n"
            "📦 *Total Items:* {}\n"
            "💰 *Due Amount:* ₹{:.2f}\n"
            "⚙️ *Status:* {}\n\n"
            "Thank you for choosing {}! 🙏\n"
            "───────────────────\n\n"
            "నమస్కారం! మీ టైలరింగ్ ఇన్‌వాయిస్ వివరాలు.\n\n"
            "👤 *కస్టమర్ ఐడి:* #{}\n"
            "👤 *పేరు:* {}\n"
            "📦 *మొత్తం వస్తువులు:* {}\n"
            "💰 *బకాయి మొత్తం:* ₹{:.2f}\n"
            "⚙️ *స్థితి:* {}\n\n"
            "{} ని ఎంచుకున్నందుకు ధన్యవాదాలు! 🙏"
        ).format(
            active_shop_name, cust_id, cust_name, total_items, net_balance_due, status, active_shop_name,
            cust_id, cust_name, total_items, net_balance_due, status, active_shop_name
        )
        
        return jsonify({'status': 'success', 'whatsapp_text': whatsapp_text})

    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/verify-owner-password', methods=['POST'])
@login_required
def verify_owner_password():
    """Checks a submitted password against the logged-in owner's real account password.
    Used to gate the Income Analytics panel on the Orders Status Board."""
    submitted = (request.get_json(silent=True) or {}).get('password', '')
    if not submitted:
        return jsonify({'valid': False}), 400

    conn = get_owners_db()
    owner = conn.execute("SELECT Password FROM Owners WHERE OwnerID=?", (session['owner_id'],)).fetchone()
    conn.close()

    if owner and check_password(submitted, owner['Password']):
        return jsonify({'valid': True})
    return jsonify({'valid': False}), 401

@app.route('/status-dashboard')
@login_required
def status_dashboard():
    conn = get_db_connection()
    all_orders = conn.execute(
        "SELECT Bills.*, Customers.Name as CustomerName, Customers.Mobile "
        "FROM Bills JOIN Customers ON Bills.CustID = Customers.CustID "
        "ORDER BY Bills.BillID DESC"
    ).fetchall()
    conn.close()

    pending   = [dict(o) for o in all_orders if o['Status'] == 'Pending']
    ready     = [dict(o) for o in all_orders if o['Status'] == 'Ready']
    delivered = [dict(o) for o in all_orders if o['Status'] == 'Delivered']

    return render_template(
        'status_dashboard.html', 
        pending_bills=pending, 
        ready_bills=ready, 
        delivered_bills=delivered
    )
# ─────────────────────────────────────────────────────────────────
# WORKERS MANAGEMENT
# ─────────────────────────────────────────────────────────────────
def _period_totals(conn, worker_id, start_date=None):
    """Sums Worked/Advance/Balance for a worker, optionally from a start date onward."""
    if start_date:
        row = conn.execute("""
            SELECT COALESCE(SUM(WorkedAmount),0) AS worked,
                   COALESCE(SUM(AdvanceAmount),0) AS advance,
                   COALESCE(SUM(BalanceAmount),0) AS balance
            FROM WorkerEntries WHERE WorkerID=? AND Date>=?""", (worker_id, start_date)).fetchone()
    else:
        row = conn.execute("""
            SELECT COALESCE(SUM(WorkedAmount),0) AS worked,
                   COALESCE(SUM(AdvanceAmount),0) AS advance,
                   COALESCE(SUM(BalanceAmount),0) AS balance
            FROM WorkerEntries WHERE WorkerID=?""", (worker_id,)).fetchone()
    return dict(row)

@app.route('/workers', methods=['GET', 'POST'])
@login_required
def workers():
    if request.method == 'POST':
        name   = request.form.get('name', '').strip()
        maker  = request.form.get('maker', '').strip()
        number = request.form.get('number', '').strip()

        if not name or not maker:
            flash("Worker name and maker type are required!", "error")
            return redirect(url_for('workers'))

        conn = get_db_connection()
        conn.execute("INSERT INTO Workers (Name, Maker, Number) VALUES (?,?,?)", (name, maker, number))
        conn.commit()
        conn.close()
        flash(f"Worker '{name}' added successfully!", "success")
        return redirect(url_for('workers'))

    conn = get_db_connection()
    raw_workers = conn.execute("SELECT * FROM Workers ORDER BY WorkerID DESC").fetchall()
    worker_list = []
    for w in raw_workers:
        totals = _period_totals(conn, w['WorkerID'])
        w_dict = dict(w)
        w_dict.update(totals)
        worker_list.append(w_dict)
    conn.close()
    return render_template('workers.html', workers=worker_list)

@app.route('/workers/<int:worker_id>')
@login_required
def worker_detail(worker_id):
    conn = get_db_connection()
    worker = conn.execute("SELECT * FROM Workers WHERE WorkerID=?", (worker_id,)).fetchone()
    if not worker:
        conn.close()
        flash("Worker not found.", "error")
        return redirect(url_for('workers'))

    now = datetime.now()
    week_start  = (now - timedelta(days=now.weekday())).strftime("%Y-%m-%d")
    month_start = now.strftime("%Y-%m-01")
    year_start  = now.strftime("%Y-01-01")

    weekly   = _period_totals(conn, worker_id, week_start)
    monthly  = _period_totals(conn, worker_id, month_start)
    yearly   = _period_totals(conn, worker_id, year_start)
    lifetime = _period_totals(conn, worker_id)

    raw_entries = conn.execute("SELECT * FROM WorkerEntries WHERE WorkerID=? ORDER BY Date DESC, EntryID DESC", (worker_id,)).fetchall()
    entries = []
    for e in raw_entries:
        lines = conn.execute("SELECT * FROM WorkerEntryLines WHERE EntryID=? ORDER BY LineID ASC", (e['EntryID'],)).fetchall()
        e_dict = dict(e)
        e_dict['Lines'] = [dict(l) for l in lines]
        entries.append(e_dict)
    conn.close()

    return render_template('worker_detail.html', worker=worker, weekly=weekly, monthly=monthly,
                            yearly=yearly, lifetime=lifetime, entries=entries,
                            today=datetime.now().strftime("%Y-%m-%d"))

@app.route('/workers/<int:worker_id>/save-entry', methods=['POST'])
@login_required
def save_worker_entry(worker_id):
    conn = get_db_connection()
    worker = conn.execute("SELECT * FROM Workers WHERE WorkerID=?", (worker_id,)).fetchone()
    if not worker:
        conn.close()
        flash("Worker not found.", "error")
        return redirect(url_for('workers'))

    date    = request.form.get('date', '').strip() or datetime.now().strftime("%Y-%m-%d")
    advance = float(request.form.get('advance_amount') or 0)

    makers   = request.form.getlist('line_maker[]')
    custids  = request.form.getlist('line_custid[]')
    items_l  = request.form.getlist('line_items[]')
    prices   = request.form.getlist('line_price[]')

    worked_amount = 0.0
    total_items   = 0
    line_rows = []
    for i in range(len(makers)):
        maker  = makers[i].strip()
        custid = custids[i].strip() if i < len(custids) else ''
        try:
            items = int(items_l[i]) if i < len(items_l) and items_l[i].strip() else 0
        except ValueError:
            items = 0
        try:
            price = float(prices[i]) if i < len(prices) and prices[i].strip() else 0.0
        except ValueError:
            price = 0.0

        if not maker and not custid and items == 0 and price == 0:
            continue  # skip a fully blank row

        subtotal = items * price
        worked_amount += subtotal
        total_items += items
        line_rows.append((maker, custid, items, price, subtotal))

    if not line_rows:
        conn.close()
        flash("Add at least one work item before saving.", "error")
        return redirect(url_for('worker_detail', worker_id=worker_id))

    balance_amount = worked_amount - advance

    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO WorkerEntries (WorkerID, Date, TotalItems, WorkedAmount, AdvanceAmount, BalanceAmount)
        VALUES (?,?,?,?,?,?)""", (worker_id, date, total_items, worked_amount, advance, balance_amount))
    entry_id = cursor.lastrowid

    for maker, custid, items, price, subtotal in line_rows:
        cursor.execute("""
            INSERT INTO WorkerEntryLines (EntryID, Maker, CustID, Items, Price, Subtotal)
            VALUES (?,?,?,?,?,?)""", (entry_id, maker, custid, items, price, subtotal))

    conn.commit()
    conn.close()
    flash("Work entry saved successfully!", "success")
    return redirect(url_for('worker_detail', worker_id=worker_id))

@app.route('/workers/entry/<int:entry_id>/delete', methods=['POST'])
@login_required
def delete_worker_entry(entry_id):
    worker_id = request.form.get('worker_id')
    conn = get_db_connection()
    conn.execute("DELETE FROM WorkerEntryLines WHERE EntryID=?", (entry_id,))
    conn.execute("DELETE FROM WorkerEntries WHERE EntryID=?", (entry_id,))
    conn.commit()
    conn.close()
    flash("Entry deleted.", "info")
    return redirect(url_for('worker_detail', worker_id=worker_id))

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)