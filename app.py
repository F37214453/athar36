import os, sqlite3, json, secrets, hashlib, hmac, re
from pathlib import Path
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
from flask import Flask, request, jsonify, send_from_directory, session
BASE=Path(__file__).resolve().parent
app=Flask(__name__)
app.secret_key=os.environ.get('SECRET_KEY') or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Strict',SESSION_COOKIE_SECURE=os.environ.get('HTTPS_ONLY','1')=='1',MAX_CONTENT_LENGTH=180000,PERMANENT_SESSION_LIFETIME=timedelta(hours=4))
DB=Path(os.environ.get('DATABASE_PATH',str(BASE/'athar36.sqlite3'))); DB.parent.mkdir(parents=True,exist_ok=True)
PASS=os.environ.get('ADMIN_PASSWORD','')
BANK=json.loads(re.search(r'<script id="bank" type="application/json">(.*?)</script>',(BASE/'index.html').read_text(),re.S).group(1)); QS={q['id']:q for arr in BANK.values() for q in arr}
def db():
 c=sqlite3.connect(DB,timeout=15);c.row_factory=sqlite3.Row;return c
def init():
 with db() as c:c.executescript('''CREATE TABLE IF NOT EXISTS visits (id INTEGER PRIMARY KEY, visitor TEXT NOT NULL, day TEXT NOT NULL); CREATE INDEX IF NOT EXISTS visits_day ON visits(day); CREATE INDEX IF NOT EXISTS visits_visitor ON visits(visitor); CREATE TABLE IF NOT EXISTS students (token TEXT PRIMARY KEY, state TEXT NOT NULL, updated TEXT NOT NULL); CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS login_attempts (key TEXT PRIMARY KEY,n INTEGER NOT NULL, until INTEGER NOT NULL);''')
init()
def now():return datetime.now(ZoneInfo('Asia/Riyadh'))
def token_hash(s):return hashlib.sha256(s.encode()).hexdigest()
def data():return request.get_json(silent=True) or {}
def err(s,n=400):return jsonify(error=s),n
def manager(c):
 r=c.execute("SELECT value FROM settings WHERE key='manager'").fetchone();return r[0] if r else 'نادية باداود'
def stats(c):return dict(visits=c.execute('SELECT COUNT(*) FROM visits').fetchone()[0],visitors=c.execute('SELECT COUNT(DISTINCT visitor) FROM visits').fetchone()[0],students=c.execute('SELECT COUNT(*) FROM students').fetchone()[0])
def clean_state(s):
 if not isinstance(s,dict):raise ValueError()
 a=s.get('answers',{}); sessions=s.get('sessions',[]);cur=s.get('current')
 if not isinstance(a,dict) or len(a)>len(QS) or not isinstance(sessions,list) or len(sessions)>200:raise ValueError()
 ans={}
 for k,v in a.items():
  if k not in QS or not isinstance(v,dict) or type(v.get('correct')) is not bool or type(v.get('attempts')) is not int or not 1<=v['attempts']<=100000:raise ValueError()
  ans[k]={'correct':v['correct'],'attempts':v['attempts']}
 valid_k=set(BANK)|{'diagnostic','challenge','review'}; sess=[]
 for r in sessions:
  if not isinstance(r,dict) or r.get('kind') not in valid_k or any(type(r.get(k)) is not int for k in ('total','answered','correct')) or not 0<=r['correct']<=r['answered']<=r['total']<=len(QS) or r['total']==0:raise ValueError()
  sess.append({k:r[k] for k in ('kind','total','answered','correct')}|{'at':str(r.get('at',''))[:35]})
 if cur is not None:
  if not isinstance(cur,dict) or cur.get('kind') not in valid_k:raise ValueError()
  ids=cur.get('ids');i=cur.get('index');rs=cur.get('results');sel=cur.get('selected');deadline=cur.get('deadline')
  if not isinstance(ids,list) or not 1<=len(ids)<=len(QS) or any(not isinstance(x,str) or x not in QS for x in ids) or len(set(ids))!=len(ids) or type(i)is not int or not 0<=i<len(ids) or not isinstance(rs,list) or len(rs) not in (i,i+1) or (sel is not None and (type(sel)is not int or not 0<=sel<4)) or (deadline is not None and (type(deadline)is not int or not 0<deadline<10**15)):raise ValueError()
  clean=[]
  for n,r in enumerate(rs):
   if not isinstance(r,dict) or r.get('id')!=ids[n] or type(r.get('choice'))is not int or not 0<=r['choice']<4:raise ValueError()
   clean.append({'id':ids[n],'choice':r['choice'],'correct':r['choice']==QS[ids[n]]['a']})
  cur={'kind':cur['kind'],'ids':ids,'index':i,'results':clean,'selected':sel,'deadline':deadline}
 return {'answers':ans,'sessions':sess,'current':cur}
def code_from(d):
 code=d.get('code','');return token_hash(code) if isinstance(code,str) and re.fullmatch(r'[A-Za-z0-9_-]{24,64}',code) else None
@app.after_request
def headers(r):
 r.headers['X-Content-Type-Options']='nosniff';r.headers['Referrer-Policy']='no-referrer';r.headers['X-Frame-Options']='DENY';r.headers['Cache-Control']='no-store';return r
@app.get('/')
def home():return send_from_directory(BASE,'index.html')
@app.post('/api/visit')
def visit():
 v=request.cookies.get('athar_visitor','')
 if not re.fullmatch(r'[a-f0-9]{32}',v):v=secrets.token_hex(16)
 with db() as c:
  c.execute('INSERT INTO visits(visitor,day) VALUES(?,?)',(v,now().date().isoformat()));r=jsonify(stats=stats(c),manager=manager(c),admin=bool(session.get('admin')))
 r.set_cookie('athar_visitor',v,max_age=31536000,httponly=True,samesite='Strict',secure=app.config['SESSION_COOKIE_SECURE']);return r
@app.post('/api/student/create')
def create():
 try:s=clean_state(data().get('state'))
 except (ValueError,TypeError,KeyError):return err('بيانات التقدم غير صالحة.')
 code=secrets.token_urlsafe(24)
 with db() as c:
  c.execute('INSERT INTO students VALUES(?,?,?)',(token_hash(code),json.dumps(s,ensure_ascii=False),now().isoformat()));return jsonify(code=code,stats=stats(c))
@app.post('/api/student/load')
def load():
 with db() as c:r=c.execute('SELECT state FROM students WHERE token=?',(code_from(data()),)).fetchone()
 return jsonify(state=json.loads(r[0])) if r else err('رمز الملف غير صحيح.',404)
@app.post('/api/state')
def save():
 d=data()
 try:s=clean_state(d.get('state'))
 except (ValueError,TypeError,KeyError):return err('بيانات التقدم غير صالحة.')
 with db() as c:
  r=c.execute('UPDATE students SET state=?,updated=? WHERE token=?',(json.dumps(s,ensure_ascii=False),now().isoformat(),code_from(d)))
  if not r.rowcount:return err('رمز الملف غير صحيح.',404)
 return jsonify(ok=True)
@app.post('/api/admin/login')
def login():
 if len(PASS)<12:return err('لم يضبط مسؤول النشر كلمة مرور الإدارة بعد.',503)
 t=int(now().timestamp());key=token_hash(request.remote_addr or 'unknown')
 with db() as c:
  r=c.execute('SELECT n,until FROM login_attempts WHERE key=?',(key,)).fetchone();n=r['n'] if r and r['until']>t else 0
  if n>=8:return err('محاولات كثيرة. أعيدي المحاولة لاحقًا.',429)
  p=data().get('password','')
  if not isinstance(p,str) or not hmac.compare_digest(p.encode(),PASS.encode()):
   c.execute('INSERT OR REPLACE INTO login_attempts VALUES(?,?,?)',(key,n+1,t+900));return err('كلمة المرور غير صحيحة.',401)
  c.execute('DELETE FROM login_attempts WHERE key=?',(key,))
 session.clear();session.permanent=True;session['admin']=True;return jsonify(ok=True)
@app.post('/api/admin/logout')
def logout():session.clear();return jsonify(ok=True)
@app.get('/api/admin/report')
def report():
 if not session.get('admin'):return err('يلزم دخول الإدارة.',401)
 with db() as c:
  st=stats(c);rows=c.execute('SELECT state FROM students').fetchall();days=[dict(day=r['day'],n=r['n']) for r in c.execute('SELECT day,COUNT(*) n FROM visits WHERE day>=? GROUP BY day ORDER BY day',((now().date()-timedelta(days=13)).isoformat(),))]
 summaries={k:{'key':k,'profiles':0,'answered':0,'correct':0} for k in BANK};st.update(active=0,completed=0,answered=0)
 for r in rows:
  s=json.loads(r[0]);a=s['answers'];st['active']+=bool(a);st['completed']+=len(s['sessions']);st['answered']+=len(a)
  for k,b in BANK.items():
   vals=[a[q['id']] for q in b if q['id'] in a];x=summaries[k];x['profiles']+=bool(vals);x['answered']+=len(vals);x['correct']+=sum(v['correct'] for v in vals)
 return jsonify(stats=st,subjects=list(summaries.values()),days=days)
@app.post('/api/admin/settings')
def settings():
 if not session.get('admin'):return err('يلزم دخول الإدارة.',401)
 v=data().get('manager','');v=v.strip() if isinstance(v,str) else ''
 if not 1<=len(v)<=80:return err('الاسم غير صالح.')
 with db() as c:c.execute("INSERT OR REPLACE INTO settings VALUES('manager',?)",(v,))
 return jsonify(ok=True)
if __name__=='__main__':app.run(host='127.0.0.1',port=int(os.environ.get('PORT','8000')))
