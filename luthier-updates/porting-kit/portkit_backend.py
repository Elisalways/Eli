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
 CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,username TEXT,created REAL);
 CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT);
 CREATE TABLE IF NOT EXISTS analytics_visitors(visitor_hash TEXT PRIMARY KEY,platform TEXT,first_seen REAL,last_seen REAL,views INT DEFAULT 0,opens INT DEFAULT 0,last_view_at REAL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS analytics_platform_views(visitor_hash TEXT,platform TEXT,views INT DEFAULT 0,PRIMARY KEY(visitor_hash,platform));
 CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT,event TEXT,detail TEXT,created REAL);
 CREATE TABLE IF NOT EXISTS profiles(username TEXT PRIMARY KEY,blob TEXT,updated REAL);CREATE TABLE IF NOT EXISTS community_ports(id INTEGER PRIMARY KEY AUTOINCREMENT,title TEXT,platform TEXT,category TEXT,description TEXT,creator TEXT,magnet TEXT,torrent_name TEXT,torrent_upload INT DEFAULT 1,version TEXT,created REAL,updated REAL);""")
 return c
def pw(p,s):return hashlib.pbkdf2_hmac("sha256",p.encode(),bytes.fromhex(s),600000).hex()
def pw_ok(p,r):return hmac.compare_digest(pw(p,r["pw_salt"]),r["pw_hash"]) or hmac.compare_digest(hashlib.pbkdf2_hmac("sha256",p.encode(),bytes.fromhex(r["pw_salt"]),200000).hex(),r["pw_hash"])
_FAILS={}
def audit(c,u,e,d=""):c.execute("INSERT INTO audit(username,event,detail,created) VALUES(?,?,?,?)",(u,e,str(d)[:300],time.time()))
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
    if len(u)<2 or len(p)<8:return self.j({"error":"username/password too short"},400)
    if c.execute("SELECT 1 FROM users WHERE lower(username)=lower(?)",(u,)).fetchone():
     return self.j({"error":"username exists — sign in"},409)
    first=c.execute("SELECT COUNT(*) FROM users").fetchone()[0]==0
    role="admin" if first else "user";salt=os.urandom(16).hex()
    c.execute("INSERT INTO users VALUES(?,?,?,?,?,?,?,?,?)",(u,salt,pw(p,salt),role,
      "admin" if first else "free",json.dumps(["*"] if first else ["ports.create"]),0,time.time(),None))
    c.commit();return self.j({**pub(c.execute("SELECT * FROM users WHERE username=?",(u,)).fetchone()),
      "first_account_admin":first,"open_subscription":not first,"signed_in":True})
   if self.path=="/login":
    _u=str(b.get("username","")).lower();_n,_t=_FAILS.get(_u,(0,0))
    if _n>=8 and time.time()-_t<900:return self.j({"error":"too many failed sign-ins — wait 15 minutes"},429)
    r=c.execute("SELECT * FROM users WHERE lower(username)=lower(?)",(str(b.get("username","")),)).fetchone()
    if not r or r["disabled"] or not pw_ok(str(b.get("password","")),r):
     _FAILS[_u]=((_n+1 if time.time()-_t<900 else 1),time.time());audit(c,_u,"login_failed");c.commit()
     return self.j({"error":"wrong username/password"},401)
    _FAILS.pop(_u,None);audit(c,r["username"],"login",self.headers.get("User-Agent","")[:120])
    tok=secrets.token_urlsafe(32)
    c.execute("INSERT INTO sessions VALUES(?,?,?)",(hashlib.sha256(tok.encode()).hexdigest(),r["username"],time.time()))
    c.execute("UPDATE users SET last_login=? WHERE username=?",(time.time(),r["username"]));c.commit()
    return self.j({**pub(r),"token":tok,"admin":r["role"]=="admin"})
   if self.path in ("/profile","/profile/save"):
    u=self.user()
    if not u:return self.j({"error":"sign in required"},401)
    if self.path=="/profile/save":
     c.execute("INSERT INTO profiles VALUES(?,?,?) ON CONFLICT(username) DO UPDATE SET blob=excluded.blob,updated=excluded.updated",
       (u["username"],json.dumps(b.get("profile") or {}),time.time()));c.commit()
     return self.j({"ok":True,"detail":"profile synced to live hub"})
    r=c.execute("SELECT blob,updated FROM profiles WHERE username=?",(u["username"],)).fetchone()
    return self.j({"profile":json.loads(r["blob"]) if r else {},"updated":r["updated"] if r else None})
   if self.path=="/checkout":
    try:return self.j(stripe_checkout(str(b.get("plan","")),str(b.get("username","")),str(b.get("method","card"))))
    except Exception as e:return self.j({"error":str(e)},503)
   if self.path in ("/admin/payout","/admin/payout/setup","/admin/payout/destination","/admin/wallet","/admin/wallet/transfer","/admin/wallet/manual"):
    u=self.user()
    if not u or u["role"]!="admin":return self.j({"error":"backend: admin sign-in required"},403)
    if not reauth(c,u,str(b.get("password",""))):
     return self.j({"error":"re-enter your admin password — payout unchanged"},401)
    if self.path=="/admin/payout/destination":
     dest=str(b.get("destination","")).lower()
     if dest not in PAYOUT_DESTINATIONS:return self.j({"error":"destination must be bank, apple_cash or debit_card"},400)
     c.execute("INSERT INTO settings VALUES('payout_destination',?) ON CONFLICT(key) DO UPDATE SET value=?",(dest,dest));c.commit()
     return self.j({"ok":True,**payout_status(c)})
    if self.path=="/admin/payout/setup":
     try:return self.j(stripe_payout_setup_link())
     except Exception as e:return self.j({"error":str(e),"configured":False},503)
    if self.path=="/admin/wallet":
     try:return self.j(wallet_status(c))
     except Exception as e:return self.j({"error":str(e),"configured":False},503)
    if self.path=="/admin/wallet/manual":
     try:return self.j(wallet_enable_manual(c))
     except Exception as e:return self.j({"error":str(e)},503)
    if self.path=="/admin/wallet/transfer":
     try:return self.j(wallet_transfer(c,b.get("amount_cents"),b.get("destination"),b.get("idempotency_key")))
     except Exception as e:return self.j({"error":str(e)},400)
    return self.j(payout_status(c))
   if self.path=="/analytics/visit":
    return self.j(analytics_record(c,b.get("platform"),b.get("anon_id"),
      (self.user()["username"] if self.user() else None)))
   if self.path=="/admin/analytics":
    u=self.user()
    if not u or u["role"]!="admin":return self.j({"error":"backend: admin sign-in required"},403)
    return self.j(analytics_summary(c))
   if self.path in ("/community","/community/publish","/community/update"):
    u=self.user()
    if self.path=="/community":
     rows=[community_public(r,u["username"] if u else None) for r in c.execute("SELECT * FROM community_ports ORDER BY platform,category,title")]
     return self.j({"ports":rows,"platforms":["pc","mac","oculus"]})
    if not u:return self.j({"error":"sign in required"},401)
    if self.path=="/community/publish":
     plat=str(b.get("platform","")).lower()
     if plat not in ("pc","mac","oculus"):return self.j({"error":"platform must be pc, mac or oculus"},400)
     cur=c.execute("INSERT INTO community_ports(title,platform,category,description,creator,magnet,torrent_name,torrent_upload,version,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
       (b.get("title"),plat,b.get("category",""),b.get("description",""),u["username"],b.get("magnet",""),b.get("torrent_name",""),1,b.get("version","1.0"),time.time(),time.time()))
     c.commit();r=c.execute("SELECT * FROM community_ports WHERE id=?",(cur.lastrowid,)).fetchone()
     return self.j({"ok":True,"port":community_public(r,u["username"])})
    r=c.execute("SELECT * FROM community_ports WHERE id=?",(b.get("id"),)).fetchone()
    if not r:return self.j({"error":"unknown community port"},404)
    if not (u["username"].lower()==str(r["creator"]).lower() or u["role"]=="admin"):
     return self.j({"error":"only the original creator or admin Eli can update this port"},403)
    for k in ("title","category","description","magnet","torrent_name","version"):
     if b.get(k) is not None:c.execute(f"UPDATE community_ports SET {k}=? WHERE id=?",(b[k],b.get("id")))
    c.execute("UPDATE community_ports SET torrent_upload=1,updated=? WHERE id=?",(time.time(),b.get("id")));c.commit()
    r=c.execute("SELECT * FROM community_ports WHERE id=?",(b.get("id"),)).fetchone()
    return self.j({"ok":True,"port":community_public(r,u["username"])})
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
PLANS={"mid":(500,"2 weeks"),"premium":(2400,"month"),"lifetime":(8500,"one-time"),"wood:100":(100,"one-time"),"wood:200":(200,"one-time"),"wood:300":(300,"one-time"),"wood:499":(499,"one-time")}
def stripe_checkout(plan,username,method="card"):
    import urllib.request,urllib.parse
    key=os.environ.get("STRIPE_SECRET_KEY","")
    if not key: raise ValueError("payments not configured yet (Stripe keys not set on backend)")
    if plan not in PLANS: raise ValueError("unknown plan")
    cents,_per=PLANS[plan]
    methods=["card","paypal","cashapp"]  # Apple Pay rides card wallet in Checkout
    data={"mode":"payment" if plan=="lifetime" or plan.startswith("wood:") else "subscription",
      "success_url":os.environ.get("PORTKIT_SUCCESS_URL","https://example.com/portkit/paid"),
      "cancel_url":os.environ.get("PORTKIT_CANCEL_URL","https://example.com/portkit/cancelled"),
      "client_reference_id":username,
      "metadata[plan]":plan,"metadata[username]":username,
      "line_items[0][quantity]":"1",
      "line_items[0][price_data][currency]":"usd",
      "line_items[0][price_data][unit_amount]":str(cents),
      "line_items[0][price_data][product_data][name]":"Buy Eli some wood 🪵" if plan.startswith("wood:") else f"PortKit {plan.title()}"}
    if plan!="lifetime" and not plan.startswith("wood:"):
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

def community_public(r, viewer=None):
    d=dict(r); d["torrent_upload_enabled"]=True; d["torrent_upload_locked"]=True
    d["can_update"]=bool(viewer and viewer.lower()==str(d.get("creator","")).lower())
    return d

# ---- v1.20.0 admin analytics (hashed, deduped unique people) ----
ANALYTICS_PLATFORMS=("windows","mac","oculus","web","other")
def _norm_platform(p):
    p=str(p or "").lower()
    if p in ANALYTICS_PLATFORMS:return p
    if p.startswith("win"):return "windows"
    if p in ("darwin","macos","osx"):return "mac"
    if p in ("quest","quest3s","vr","meta quest"):return "oculus"
    if p in ("browser","website","site"):return "web"
    return "other"
def analytics_record(c,platform=None,anon_id=None,account=None,now=None):
    now=float(now or time.time());plat=_norm_platform(platform)
    ident=("account:"+str(account).lower()) if account else ("anon:"+str(anon_id)[:128] if anon_id else "anon:unknown")
    secret=os.environ.get("PORTKIT_ANALYTICS_SALT","portkit-analytics")
    vh=hashlib.sha256((secret+"|"+ident).encode()).hexdigest()
    r=c.execute("SELECT * FROM analytics_visitors WHERE visitor_hash=?",(vh,)).fetchone()
    is_new=r is None
    counted=is_new or (now-float(r["last_view_at"] or 0)>=1800)
    if is_new:c.execute("INSERT INTO analytics_visitors VALUES(?,?,?,?,?,?,?)",(vh,plat,now,now,1,1,now))
    else:c.execute("UPDATE analytics_visitors SET platform=?,last_seen=?,opens=opens+1,views=views+?,last_view_at=? WHERE visitor_hash=?",
      (plat,now,1 if counted else 0,now if counted else r["last_view_at"],vh))
    if counted:c.execute("INSERT INTO analytics_platform_views VALUES(?,?,1) ON CONFLICT(visitor_hash,platform) DO UPDATE SET views=views+1",(vh,plat))
    c.commit()
    return {"recorded":True,"platform":plat,"new_unique_person":is_new,"counted_view":counted,"deduped":not counted}
def analytics_summary(c,now=None):
    now=float(now or time.time())
    tot=c.execute("SELECT COUNT(*) u,COALESCE(SUM(views),0) v,COALESCE(SUM(opens),0) o FROM analytics_visitors").fetchone()
    by={}
    for plat in ANALYTICS_PLATFORMS:
        by[plat]={"unique_people":c.execute("SELECT COUNT(DISTINCT visitor_hash) FROM analytics_platform_views WHERE platform=?",(plat,)).fetchone()[0],
                  "views":c.execute("SELECT COALESCE(SUM(views),0) FROM analytics_platform_views WHERE platform=?",(plat,)).fetchone()[0]}
    return {"total_views":int(tot["v"]),"total_opens_raw":int(tot["o"]),"unique_people":int(tot["u"]),
      "new_people_24h":c.execute("SELECT COUNT(*) FROM analytics_visitors WHERE first_seen>=?",(now-86400,)).fetchone()[0],
      "new_people_7d":c.execute("SELECT COUNT(*) FROM analytics_visitors WHERE first_seen>=?",(now-7*86400,)).fetchone()[0],
      "by_platform":by,"privacy":"Hashed visitor ID only; repeat opens/new tabs deduped."}

# ---- v1.20.1 admin payout destination (Stripe hosted, no raw details) ----
PAYOUT_DESTINATIONS=("bank","apple_cash","debit_card")
PAYOUT_EXPLANATION=("Apple Pay is how buyers pay; processors do not settle card/PayPal/Cash App "
 "money into an Apple Pay wallet. Stripe collects Apple Pay/card/PayPal/Cash App and pays out to "
 "your bank, eligible debit card, or Apple Cash where supported. Bank details go only on Stripe's "
 "hosted setup page, never stored here.")
def reauth(c,u,password):
    if not password:return False
    r=c.execute("SELECT * FROM users WHERE username=?",(u["username"],)).fetchone()
    return bool(r and pw_ok(password,r))
def payout_status(c):
    r=c.execute("SELECT value FROM settings WHERE key='payout_destination'").fetchone()
    return {"destination":(r[0] if r else "bank"),"destinations":list(PAYOUT_DESTINATIONS),
      "explanation":PAYOUT_EXPLANATION,"raw_details_stored":False,
      "configured":bool(os.environ.get("STRIPE_SECRET_KEY") and os.environ.get("STRIPE_CONNECTED_ACCOUNT_ID"))}
def stripe_payout_setup_link():
    """Stripe hosted account-link for payout bank/debit setup. Keys and
    account id from backend env only; no bank data touches PortKit."""
    import urllib.request,urllib.parse
    key=os.environ.get("STRIPE_SECRET_KEY",""); acct=os.environ.get("STRIPE_CONNECTED_ACCOUNT_ID","")
    if not key or not acct:
        raise ValueError("payout setup not configured: set STRIPE_SECRET_KEY + STRIPE_CONNECTED_ACCOUNT_ID in backend env")
    data={"account":acct,"type":"account_onboarding",
      "refresh_url":os.environ.get("PORTKIT_PAYOUT_REFRESH_URL","https://example.com/portkit/payout"),
      "return_url":os.environ.get("PORTKIT_PAYOUT_RETURN_URL","https://example.com/portkit/payout-done")}
    req=urllib.request.Request("https://api.stripe.com/v1/account_links",
      data=urllib.parse.urlencode(data).encode(),
      headers={"Authorization":"Bearer "+key,"Content-Type":"application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req,timeout=20) as r: link=json.loads(r.read())
    return {"ok":True,"setup_url":link.get("url"),"expires_at":link.get("expires_at"),
            "detail":"Open Stripe secure setup to add/verify payout bank or debit card."}


# ---- v1.20.2 admin wallet (Stripe balance, manual payout) ----
WALLET_EXPLANATION=("Payments land in your Stripe balance (your wallet) first. You can leave money "
 "sitting there and transfer out manually whenever, to bank / eligible debit / Apple Cash where supported, "
 "once payout setup is verified. Delaying bank connect: you can delay adding a bank while setting up, but "
 "Stripe will eventually require identity verification and a payout bank/debit before money can leave, and "
 "may hold/restrict payouts until then (legal/KYC rules) — funds stay in Stripe, not in PortKit. "
 "No bank details are ever stored here; they go only on Stripe's hosted setup.")
def _stripe_api(method,path,data=None,idempotency_key=None):
    import urllib.request,urllib.parse
    key=os.environ.get("STRIPE_SECRET_KEY","")
    if not key:raise ValueError("wallet not configured: set STRIPE_SECRET_KEY in backend env")
    headers={"Authorization":"Bearer "+key}
    acct=os.environ.get("STRIPE_CONNECTED_ACCOUNT_ID","")
    if acct and not path.startswith("/v1/accounts/"):headers["Stripe-Account"]=acct
    if idempotency_key:headers["Idempotency-Key"]=str(idempotency_key)[:255]
    body=None
    if data is not None:
        body=urllib.parse.urlencode(data).encode();headers["Content-Type"]="application/x-www-form-urlencoded"
    req=urllib.request.Request("https://api.stripe.com"+path,data=body,headers=headers,method=method)
    with urllib.request.urlopen(req,timeout=25) as r:return json.loads(r.read())
def _wallet_table(c):
    c.execute("CREATE TABLE IF NOT EXISTS wallet_payouts(id TEXT PRIMARY KEY,amount_cents INT,currency TEXT,destination TEXT,status TEXT,created REAL,idempotency_key TEXT UNIQUE)")
def wallet_status(c):
    _wallet_table(c)
    hist=[dict(r) for r in c.execute("SELECT * FROM wallet_payouts ORDER BY created DESC LIMIT 50")]
    base={"explanation":WALLET_EXPLANATION,"raw_details_stored":False,"history":hist,
      "destinations":list(PAYOUT_DESTINATIONS),"manual_payout":True,
      "bank_connect_delay":"Delay as long as Stripe allows during setup; identity + payout bank/debit eventually required before transfer out."}
    if not os.environ.get("STRIPE_SECRET_KEY"):
        return {**base,"configured":False,"available_cents":None,"pending_cents":None,"currency":"usd",
          "detail":"Wallet not configured yet: host backend, set STRIPE_SECRET_KEY (+ STRIPE_CONNECTED_ACCOUNT_ID) in backend env."}
    bal=_stripe_api("GET","/v1/balance")
    def total(k):return sum(int(x.get("amount",0)) for x in bal.get(k,[]) if x.get("currency")=="usd")
    return {**base,"configured":True,"available_cents":total("available"),"pending_cents":total("pending"),
      "currency":"usd","balance":bal}
def wallet_enable_manual(c):
    acct=os.environ.get("STRIPE_CONNECTED_ACCOUNT_ID","")
    if not acct:raise ValueError("set STRIPE_CONNECTED_ACCOUNT_ID first, then enable manual payouts")
    r=_stripe_api("POST",f"/v1/accounts/{acct}",{"settings[payouts][schedule][interval]":"manual"})
    return {"ok":True,"manual_payout":True,"detail":"Manual payouts on: money sits in Stripe wallet until you transfer out. Identity/bank verification still eventually required by Stripe.","account":r.get("id")}
def wallet_transfer(c,amount_cents,destination="bank",idempotency_key=None):
    _wallet_table(c)
    dest=str(destination or "bank").lower()
    if dest not in PAYOUT_DESTINATIONS:raise ValueError("destination must be bank, apple_cash or debit_card")
    try:amt=int(amount_cents)
    except Exception:raise ValueError("amount_cents must be a whole number of cents")
    if amt<=0:raise ValueError("transfer amount must be more than $0")
    idem=str(idempotency_key or secrets.token_hex(16))
    prev=c.execute("SELECT * FROM wallet_payouts WHERE idempotency_key=?",(idem,)).fetchone()
    if prev:return {"ok":True,"duplicate":True,"payout":dict(prev),"detail":"Already sent — duplicate transfer blocked."}
    st=wallet_status(c)
    if not st["configured"]:raise ValueError(st["detail"])
    if amt>int(st["available_cents"] or 0):raise ValueError("amount is more than available wallet balance")
    data={"amount":str(amt),"currency":"usd","method":"instant" if dest=="debit_card" else "standard",
          "metadata[destination]":dest,"metadata[source]":"portkit_admin_wallet"}
    po=_stripe_api("POST","/v1/payouts",data,idempotency_key=idem)
    c.execute("INSERT INTO wallet_payouts VALUES(?,?,?,?,?,?,?)",
      (po.get("id") or idem,amt,"usd",dest,po.get("status","pending"),time.time(),idem));c.commit()
    return {"ok":True,"payout_id":po.get("id"),"amount_cents":amt,"destination":dest,
      "status":po.get("status"),"detail":"Transfer sent from Stripe wallet. Arrival time is Stripe/bank dependent."}
