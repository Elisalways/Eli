#!/usr/bin/env python3
"""PortKit global backend — host this ONE server; every install talks to it.
First account EVER created becomes admin (Eli), one-time globally:
after that, register = normal user forever, no second first-admin on
any download/install. Backend/admin endpoints require admin sign-in.
Passwords: salted PBKDF2 hashes only. Run: python3 portkit_backend.py 8787
Set PORTKIT_BACKEND_URL=https://your-host in the app environment."""
import json,os,sqlite3,time,hashlib,hmac,secrets
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
DB=os.environ.get("PORTKIT_BACKEND_DB","portkit-global.db")
def db():
 c=sqlite3.connect(DB);c.row_factory=sqlite3.Row
 c.executescript("""CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY,pw_salt TEXT,pw_hash TEXT,
 role TEXT,plan TEXT,permissions TEXT,disabled INT DEFAULT 0,created REAL,last_login REAL);
 CREATE TABLE IF NOT EXISTS websites(id INTEGER PRIMARY KEY,name TEXT,url TEXT,category TEXT,notes TEXT);
 CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,username TEXT,created REAL);""")
 return c
def pw(p,s):return hashlib.pbkdf2_hmac("sha256",p.encode(),bytes.fromhex(s),200000).hex()
def pub(r):
 d=dict(r);d.pop("pw_hash",None);d.pop("pw_salt",None)
 d["permissions"]=json.loads(d.get("permissions") or "[]")
 if d["role"]=="admin":d.update(plan="admin",unlimited=True)
 return d
class H(BaseHTTPRequestHandler):
 def log_message(self,*a):pass
 def j(self,o,c=200):
  b=json.dumps(o).encode();self.send_response(c);self.send_header("Content-Type","application/json")
  self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
 def body(self):return json.loads(self.rfile.read(int(self.headers.get("Content-Length",0))) or b"{}")
 def user(self):
  t=self.headers.get("Authorization","").removeprefix("Bearer ").strip()
  if not t:return None
  c=db();r=c.execute("SELECT u.* FROM sessions s JOIN users u ON u.username=s.username WHERE s.token_hash=?",
    (hashlib.sha256(t.encode()).hexdigest(),)).fetchone();c.close();return r
 def do_POST(self):
  b=self.body();c=db()
  try:
   if self.path=="/register":
    u,p=str(b.get("username","")).strip(),str(b.get("password",""))
    if len(u)<2 or len(p)<6:return self.j({"error":"username/password too short"},400)
    if c.execute("SELECT 1 FROM users WHERE lower(username)=lower(?)",(u,)).fetchone():
     return self.j({"error":"username exists — sign in"},409)
    first=c.execute("SELECT COUNT(*) FROM users").fetchone()[0]==0
    role="admin" if first else "user";salt=os.urandom(16).hex()
    c.execute("INSERT INTO users VALUES(?,?,?,?,?,?,?,?,?)",(u,salt,pw(p,salt),role,
      "admin" if first else "free",json.dumps(["*"] if first else ["ports.create"]),0,time.time(),None))
    c.commit();return self.j({**pub(c.execute("SELECT * FROM users WHERE username=?",(u,)).fetchone()),
      "first_account_admin":first})
   if self.path=="/login":
    r=c.execute("SELECT * FROM users WHERE lower(username)=lower(?)",(str(b.get("username","")),)).fetchone()
    if not r or r["disabled"] or not hmac.compare_digest(pw(str(b.get("password","")),r["pw_salt"]),r["pw_hash"]):
     return self.j({"error":"wrong username/password"},401)
    tok=secrets.token_urlsafe(32)
    c.execute("INSERT INTO sessions VALUES(?,?,?)",(hashlib.sha256(tok.encode()).hexdigest(),r["username"],time.time()))
    c.execute("UPDATE users SET last_login=? WHERE username=?",(time.time(),r["username"]));c.commit()
    return self.j({**pub(r),"token":tok,"admin":r["role"]=="admin"})
   u=self.user()
   if not u or u["role"]!="admin":return self.j({"error":"backend: admin sign-in required"},403)
   if self.path=="/admin/users":
    return self.j({"users":[pub(r) for r in c.execute("SELECT * FROM users ORDER BY username")]})
   if self.path=="/admin/user":
    act,tgt=b.get("action"),b.get("username")
    if act=="set_plan":c.execute("UPDATE users SET plan=? WHERE username=?",(b.get("plan"),tgt))
    elif act=="set_permissions":c.execute("UPDATE users SET permissions=? WHERE username=?",(json.dumps(b.get("permissions") or []),tgt))
    elif act=="disable":c.execute("UPDATE users SET disabled=? WHERE username=?",(1 if b.get("disabled",True) else 0,tgt))
    elif act=="delete" and tgt.lower()!=u["username"].lower():c.execute("DELETE FROM users WHERE username=?",(tgt,))
    else:return self.j({"error":"unknown/protected action"},400)
    c.commit();return self.j({"ok":True,"users":[pub(r) for r in c.execute("SELECT * FROM users ORDER BY username")]})
   if self.path=="/websites":
    if b.get("action")=="add":c.execute("INSERT INTO websites(name,url,category,notes) VALUES(?,?,?,?)",
      (b.get("name"),b.get("url"),b.get("category",""),b.get("notes","")))
    elif b.get("action")=="delete":c.execute("DELETE FROM websites WHERE id=?",(b.get("id"),))
    c.commit();return self.j({"websites":[dict(r) for r in c.execute("SELECT * FROM websites ORDER BY name")]})
   return self.j({"error":"not found"},404)
  finally:c.close()
if __name__=="__main__":
 import sys;port=int(sys.argv[1]) if len(sys.argv)>1 else 8787
 print(f"PortKit global backend on :{port} (first account ever = admin, one-time)")
 ThreadingHTTPServer(("0.0.0.0",port),H).serve_forever()
