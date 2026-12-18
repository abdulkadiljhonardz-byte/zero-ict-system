import os, secrets, sqlite3, smtplib, hashlib
from email.message import EmailMessage
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from flask import Flask, jsonify, request, session, send_from_directory, Response
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
try:
    from authlib.integrations.flask_client import OAuth
except ImportError:
    OAuth = None

BASE = Path(__file__).resolve().parent
load_dotenv(BASE / '.env')
DB_DIR = BASE / 'data'; DB_DIR.mkdir(exist_ok=True)
DB_PATH = DB_DIR / 'zero_ict.sqlite'
app = Flask(__name__, static_folder=None)
app.secret_key = os.environ.get('FLASK_SECRET_KEY') or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax', SESSION_COOKIE_SECURE=os.environ.get('FLASK_HTTPS') == '1')
oauth = OAuth(app) if OAuth else None
if oauth and os.environ.get('GOOGLE_CLIENT_ID') and os.environ.get('GOOGLE_CLIENT_SECRET'):
    oauth.register(name='google', client_id=os.environ['GOOGLE_CLIENT_ID'], client_secret=os.environ['GOOGLE_CLIENT_SECRET'], server_metadata_url='https://accounts.google.com/.well-known/openid-configuration', client_kwargs={'scope':'openid email profile'})

def db():
    con = sqlite3.connect(DB_PATH); con.row_factory = sqlite3.Row
    con.executescript('''CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, phone TEXT, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'client', created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS service_requests (id INTEGER PRIMARY KEY, reference TEXT UNIQUE NOT NULL, service TEXT NOT NULL, full_name TEXT NOT NULL, contact TEXT NOT NULL, municipality TEXT NOT NULL, barangay TEXT NOT NULL, address TEXT NOT NULL, landmark TEXT, map_link TEXT, concern TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Pending', created_at TEXT NOT NULL, client_id INTEGER);''')
    for sql in ('ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0','ALTER TABLE users ADD COLUMN verification_hash TEXT','ALTER TABLE users ADD COLUMN verification_expires REAL'):
        try: con.execute(sql)
        except sqlite3.OperationalError: pass
    return con

def user_required(role=None):
    user = session.get('user')
    if not user: return jsonify(error='Login required.'), 401
    if role and user['role'] != role: return jsonify(error='Access denied.'), 403
    return user

def clean(value, limit=500): return str(value or '').strip()[:limit]
def now(): return datetime.now(timezone.utc).isoformat()
def rowdict(row): return dict(row) if row else None
def send_code(email, code):
    host=os.environ.get('SMTP_HOST'); sender=os.environ.get('SMTP_FROM'); password=os.environ.get('SMTP_PASSWORD')
    if not all((host, sender, password)): return False
    msg=EmailMessage(); msg['Subject']='ZERO ICT email verification'; msg['From']=sender; msg['To']=email; msg.set_content(f'Your ZERO ICT verification code is {code}. It expires in 10 minutes.')
    with smtplib.SMTP(host, int(os.environ.get('SMTP_PORT','587')), timeout=15) as smtp:
        smtp.starttls(); smtp.login(sender,password); smtp.send_message(msg)
    return True

@app.after_request
def headers(response):
    response.headers.update({'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'strict-origin-when-cross-origin','Cache-Control':'no-store' if request.path.startswith('/api') else 'no-cache'})
    return response

@app.route('/')
def home(): return send_from_directory(BASE, 'index.html')
@app.route('/portal')
@app.route('/portal.php')
def portal(): return Response((BASE / 'portal.php').read_text(encoding='utf-8'), mimetype='text/html')
@app.route('/<path:name>')
def files(name): return send_from_directory(BASE, name)

@app.route('/auth/google')
def google_login():
    if not oauth or not os.environ.get('GOOGLE_CLIENT_ID'): return 'Google login is not configured. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET.', 503
    return oauth.google.authorize_redirect(os.environ.get('GOOGLE_REDIRECT_URI', request.host_url.rstrip('/') + '/auth/google/callback'))

@app.route('/auth/google/callback')
def google_callback():
    if not oauth: return 'Google login is not configured.', 503
    try: token=oauth.google.authorize_access_token(); info=token.get('userinfo') or oauth.google.userinfo()
    except Exception: return 'Google authentication failed.', 401
    email=(info.get('email') or '').lower()
    if not email or info.get('email_verified') is False: return 'A verified Google email is required.', 403
    con=db(); u=con.execute('SELECT * FROM users WHERE email=?',(email,)).fetchone()
    if not u:
        cur=con.execute('INSERT INTO users(name,email,phone,password_hash,role,created_at) VALUES(?,?,?,?,?,?)',(clean(info.get('name') or info.get('given_name') or 'Google Client',100),email,'',generate_password_hash(secrets.token_urlsafe(32)),'client',now())); con.commit(); uid=cur.lastrowid; name=info.get('name') or 'Google Client'
    else: uid=u['id']; name=u['name']
    session.clear(); session['user']={'id':uid,'name':name,'email':email,'role':'client'}; session['csrf']=secrets.token_urlsafe(32)
    return '<script>window.location.replace("/");</script>'

@app.route('/api', methods=['GET','POST'])
@app.route('/api.php', methods=['GET','POST'])
def api():
    action = request.args.get('action',''); con = db()
    if action == 'me': return jsonify(user=session.get('user'))
    if action == 'csrf':
        session.setdefault('csrf', secrets.token_urlsafe(32)); return jsonify(csrf=session['csrf'])
    if request.method == 'POST' and action not in ('login','register'):
        session.setdefault('csrf', secrets.token_urlsafe(32))
        if request.headers.get('X-CSRF-Token') != session['csrf']: return jsonify(error='Invalid security token.'), 403
    data = request.get_json(silent=True) or request.form.to_dict()
    if action == 'register':
        name,email,password=clean(data.get('name'),100),clean(data.get('email'),160).lower(),data.get('password','')
        if not name or '@' not in email or len(password)<8: return jsonify(error='Name, valid email, and 8-character password are required.'),422
        code=f'{secrets.randbelow(1000000):06d}'
        try:
            cur=con.execute('INSERT INTO users(name,email,phone,password_hash,role,created_at,email_verified,verification_hash,verification_expires) VALUES(?,?,?,?,?,?,?,?,?)',(name,email,clean(data.get('phone'),30),generate_password_hash(password),'client',now(),0,hashlib.sha256(code.encode()).hexdigest(),datetime.now(timezone.utc).timestamp()+600)); con.commit()
        except sqlite3.IntegrityError: return jsonify(error='Email is already registered.'),409
        try: sent=send_code(email,code)
        except Exception: sent=False
        if not sent: con.execute('DELETE FROM users WHERE id=?',(cur.lastrowid,)); con.commit(); return jsonify(error='Email service is not configured.'),503
        return jsonify(ok=True,verification_required=True,email=email,message='Verification code sent to your email.')
    if action == 'verify_email':
        email=clean(data.get('email'),160).lower(); code=clean(data.get('code'),6); u=con.execute('SELECT * FROM users WHERE email=?',(email,)).fetchone()
        valid=u and not u['email_verified'] and u['verification_hash'] and datetime.now(timezone.utc).timestamp()<float(u['verification_expires'] or 0) and secrets.compare_digest(u['verification_hash'],hashlib.sha256(code.encode()).hexdigest())
        if not valid: return jsonify(error='Invalid or expired verification code.'),422
        con.execute('UPDATE users SET email_verified=1,verification_hash=NULL,verification_expires=NULL WHERE id=?',(u['id'],)); con.commit(); session.clear(); session['user']={'id':u['id'],'name':u['name'],'email':u['email'],'role':u['role']}; session['csrf']=secrets.token_urlsafe(32); return jsonify(ok=True,user=session['user'],csrf=session['csrf'])
    if action == 'login':
        u=con.execute('SELECT * FROM users WHERE email=?',(clean(data.get('email'),160).lower(),)).fetchone()
        if not u or not check_password_hash(u['password_hash'],data.get('password','')): return jsonify(error='Invalid email or password.'),401
        if u['role']=='client' and not u['email_verified']: return jsonify(error='Please verify your email before logging in.'),403
        session.clear(); session['user']={'id':u['id'],'name':u['name'],'email':u['email'],'role':u['role']}; session['csrf']=secrets.token_urlsafe(32); return jsonify(ok=True,user=session['user'],csrf=session['csrf'])
    if action == 'logout': session.clear(); return jsonify(ok=True)
    if action == 'book':
        u=user_required('client')
        if not isinstance(u,dict): return u
        required=['service','full_name','contact','municipality','barangay','address','concern']
        if any(not clean(data.get(k)) for k in required): return jsonify(error='Complete all required fields.'),422
        if data.get('municipality') not in ('Jolo','Patikul'): return jsonify(error='Service is limited to Jolo and Patikul.'),422
        ref='ZERO-'+datetime.now().strftime('%y%m%d')+'-'+secrets.token_hex(3).upper()
        con.execute('INSERT INTO service_requests(reference,service,full_name,contact,municipality,barangay,address,landmark,map_link,concern,created_at,client_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',(ref,clean(data['service'],80),clean(data['full_name'],100),clean(data['contact'],30),data['municipality'],clean(data['barangay'],100),clean(data['address'],300),clean(data.get('landmark'),150),clean(data.get('map_link'),300),clean(data['concern'],1000),now(),u['id'])); con.commit(); return jsonify(ok=True,reference=ref,status='Pending')
    if action == 'lookup':
        u=user_required();
        if not isinstance(u,dict): return u
        ref=clean(request.args.get('reference') or data.get('reference'),40).upper(); row=con.execute('SELECT reference,service,municipality,status,created_at FROM service_requests WHERE reference=? AND (client_id=? OR ?="technician")',(ref,u['id'],u['role'])).fetchone()
        return (jsonify(ok=True,request=rowdict(row)) if row else (jsonify(error='Reference not found.'),404))
    if action == 'my_requests':
        u=user_required('client');
        if not isinstance(u,dict): return u
        return jsonify(requests=[rowdict(x) for x in con.execute('SELECT reference,service,municipality,status,created_at FROM service_requests WHERE client_id=? ORDER BY id DESC',(u['id'],))])
    if action == 'all_requests':
        u=user_required('technician');
        if not isinstance(u,dict): return u
        return jsonify(requests=[rowdict(x) for x in con.execute('SELECT id,reference,service,full_name,contact,municipality,barangay,address,concern,status,created_at FROM service_requests ORDER BY id DESC')])
    if action == 'update_status':
        u=user_required('technician');
        if not isinstance(u,dict): return u
        if data.get('status') not in ('Pending','Confirmed','In Progress','Completed','Cancelled'): return jsonify(error='Invalid status.'),422
        con.execute('UPDATE service_requests SET status=? WHERE reference=?',(data['status'],clean(data.get('reference'),40).upper())); con.commit(); return jsonify(ok=True)
    if action == 'cancel_request':
        u=user_required('client')
        if not isinstance(u,dict): return u
        ref=clean(data.get('reference'),40).upper(); row=con.execute('SELECT status FROM service_requests WHERE reference=? AND client_id=?',(ref,u['id'])).fetchone()
        if not row: return jsonify(error='Request not found.'),404
        if row['status'] != 'Pending': return jsonify(error='Only pending requests can be cancelled.'),409
        con.execute('UPDATE service_requests SET status="Cancelled" WHERE reference=? AND client_id=?',(ref,u['id'])); con.commit(); return jsonify(ok=True)
    if action == 'chat':
        message=clean(data.get('message'),1000)
        if not message: return jsonify(error='Message is required.'),422
        # AI calls belong here; the API key never reaches the browser.
        q=message.lower(); reply=('Nagse-serve kami sa Jolo at Patikul, Sulu.' if ('saan' in q or 'location' in q) else 'Matutulungan ka namin sa CCTV, Wi-Fi/networking, printer, computer, software, at ICT support. Mag-login bilang client para makapag-book.')
        return jsonify(ok=True,reply=reply,source='local')
    return jsonify(error='Unknown action.'),404

if __name__ == '__main__': app.run(host='127.0.0.1', port=int(os.environ.get('PORT',8000)), debug=False)
