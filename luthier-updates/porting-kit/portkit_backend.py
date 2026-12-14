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
  b=json.dumps(o).encode();self.send_response(c);self.send_header("Content-Type","application/json");self.send_header("X-Content-Type-Options","nosniff");self.send_header("X-Frame-Options","DENY");self.send_header("Cache-Control","no-store")
  self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
 def body(self):return json.loads(self.rfile.read(int(self.headers.get("Content-Length",0))) or b"{}")
 def user(self):
  t=self.headers.get("Authorization","").removeprefix("Bearer ").strip()
  if not t:return None
  c=db();r=c.execute("SELECT u.* FROM sessions s JOIN users u ON u.username=s.username WHERE s.token_hash=? AND s.created>?",
    (hashlib.sha256(t.encode()).hexdigest(),time.time()-30*86400)).fetchone();c.close();return r
 def do_POST(self):
  if self.path=="/stripe-webhook":
   raw=self.rfile.read(int(self.headers.get("Content-Length",0)))
   if not verify_stripe_webhook(raw,self.headers.get("Stripe-Signature","")):
    return self.j({"error":"bad signature"},400)
   return self.j(apply_payment_event(json.loads(raw)))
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
   if self.path=="/checkout":
    try:return self.j(stripe_checkout(str(b.get("plan","")),str(b.get("username","")),str(b.get("method","card"))))
    except Exception as e:return self.j({"error":str(e)},503)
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

# ---- v1.19.0 payments + security (appended; see PAYMENTS-SECURITY.txt) ----
# Stripe hosted Checkout creation + signed webhook grant. Keys ONLY from
# env on this host. Apple Pay/card/PayPal/Cash App are buyer methods;
# settlement = Stripe payout to Eli's bank. No card data ever touches us.
PLANS={"mid":(500,"2 weeks"),"premium":(2400,"month"),"lifetime":(8500,"one-time")}
def stripe_checkout(plan,username,method="card"):
    import urllib.request,urllib.parse
    key=os.environ.get("STRIPE_SECRET_KEY","")
    if not key: raise ValueError("payments not configured yet (Stripe keys not set on backend)")
    if plan not in PLANS: raise ValueError("unknown plan")
    cents,_per=PLANS[plan]
    methods=["card","paypal","cashapp"]  # Apple Pay rides card wallet in Checkout
    data={"mode":"payment" if plan=="lifetime" else "subscription",
      "success_url":os.environ.get("PORTKIT_SUCCESS_URL","https://example.com/portkit/paid"),
      "cancel_url":os.environ.get("PORTKIT_CANCEL_URL","https://example.com/portkit/cancelled"),
      "client_reference_id":username,
      "metadata[plan]":plan,"metadata[username]":username,
      "line_items[0][quantity]":"1",
      "line_items[0][price_data][currency]":"usd",
      "line_items[0][price_data][unit_amount]":str(cents),
      "line_items[0][price_data][product_data][name]":f"PortKit {plan.title()}"}
    if plan!="lifetime":
        data["line_items[0][price_data][recurring][interval]"]="month" if plan=="premium" else "week"
        if plan=="mid": data["line_items[0][price_data][recurring][interval_count]"]="2"
    for i,m in enumerate(methods): data[f"payment_method_types[{i}]"]=m
    req=urllib.request.Request("https://api.stripe.com/v1/checkout/sessions",
      data=urllib.parse.urlencode(data).encode(),
      headers={"Authorization":"Bearer "+key,"Content-Type":"application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req,timeout=20) as r:
        sess=json.loads(r.read())
    return {"url":sess.get("url"),"id":sess.get("id"),"methods":["apple_pay","card","paypal","cashapp"]}
def verify_stripe_webhook(payload_bytes, sig_header, secret=None, tolerance=300):
    secret=secret or os.environ.get("STRIPE_WEBHOOK_SECRET","")
    if not secret or not sig_header: return False
    parts=dict(x.split("=",1) for x in sig_header.split(",") if "=" in x)
    ts, sig = parts.get("t",""), parts.get("v1","")
    if not ts or not sig or abs(time.time()-int(ts))>tolerance: return False
    expect=hmac.new(secret.encode(), f"{ts}.".encode()+payload_bytes, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expect, sig)
def apply_payment_event(event):
    """Idempotent grant on checkout.session.completed."""
    if event.get("type")!="checkout.session.completed": return {"ignored":event.get("type")}
    obj=(event.get("data") or {}).get("object") or {}
    md=obj.get("metadata") or {}; plan,username=md.get("plan"),md.get("username") or obj.get("client_reference_id")
    if plan not in PLANS or not username: return {"error":"missing plan/username"}
    c=db(); c.executescript("CREATE TABLE IF NOT EXISTS payment_events(id TEXT PRIMARY KEY,plan TEXT,username TEXT,at REAL)")
    if c.execute("SELECT 1 FROM payment_events WHERE id=?",(event.get("id"),)).fetchone():
        c.close(); return {"duplicate":True}
    c.execute("INSERT INTO payment_events VALUES(?,?,?,?)",(event.get("id"),plan,username,time.time()))
    c.execute("UPDATE users SET plan=? WHERE lower(username)=lower(?)",(plan,username))
    c.commit(); c.close(); return {"granted":plan,"username":username}
