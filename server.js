// Grievance Portal backend: Express + built-in node:sqlite (Node 22.13+), bcrypt passwords, JWT roles, AES-256-GCM field encryption
const express=require('express'),{DatabaseSync}=require('node:sqlite'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken'),
crypto=require('crypto'),helmet=require('helmet'),rateLimit=require('express-rate-limit'),fs=require('fs'),path=require('path');
const multer=require('multer'),nodemailer=require('nodemailer');
fs.mkdirSync('data/uploads',{recursive:true});
const secret=f=>{const p=path.join('data',f);if(!fs.existsSync(p))fs.writeFileSync(p,crypto.randomBytes(32).toString('hex'),{mode:0o600});return fs.readFileSync(p,'utf8').trim()};
const KEY=Buffer.from(process.env.ENC_KEY||secret('enc.key'),'hex'),JWT_SECRET=process.env.JWT_SECRET||secret('jwt.key');
const enc=t=>{const iv=crypto.randomBytes(12),c=crypto.createCipheriv('aes-256-gcm',KEY,iv),d=Buffer.concat([c.update(String(t),'utf8'),c.final()]);return [iv,c.getAuthTag(),d].map(b=>b.toString('base64')).join('.')};
const dec=s=>{try{const[i,t,d]=s.split('.').map(x=>Buffer.from(x,'base64')),c=crypto.createDecipheriv('aes-256-gcm',KEY,i);c.setAuthTag(t);return Buffer.concat([c.update(d),c.final()]).toString('utf8')}catch{return '[unreadable]'}};

const encBuf=b=>{const iv=crypto.randomBytes(12),c=crypto.createCipheriv('aes-256-gcm',KEY,iv),d=Buffer.concat([c.update(b),c.final()]);return Buffer.concat([iv,c.getAuthTag(),d])};
const decBuf=b=>{const c=crypto.createDecipheriv('aes-256-gcm',KEY,b.subarray(0,12));c.setAuthTag(b.subarray(12,28));return Buffer.concat([c.update(b.subarray(28)),c.final()])};
const db=new DatabaseSync('data/portal.db');db.exec('PRAGMA journal_mode=WAL');
try{db.exec('ALTER TABLE users ADD COLUMN phone TEXT')}catch{}
db.exec(`CREATE TABLE IF NOT EXISTS attachments(id INTEGER PRIMARY KEY,complaint_id INTEGER,name TEXT,mime TEXT,path TEXT);
CREATE TABLE IF NOT EXISTS reset_tokens(hash TEXT PRIMARY KEY,user_id INTEGER,expires INTEGER);`);
// ---- Notifications: email (SMTP) and SMS (Twilio). Without credentials they print to the console. Never include complaint content. ----
const BASE=process.env.BASE_URL||'http://localhost:'+(process.env.PORT||3000);
const mailer=process.env.SMTP_HOST?nodemailer.createTransport({host:process.env.SMTP_HOST,port:+(process.env.SMTP_PORT||587),auth:{user:process.env.SMTP_USER,pass:process.env.SMTP_PASS}}):null;
async function email(to,subject,text){if(!mailer){console.log(`[email to ${to}] ${subject}\n${text}\n`);return}
 try{await mailer.sendMail({from:process.env.MAIL_FROM||process.env.SMTP_USER,to,subject,text})}catch(e){console.error('email failed:',e.message)}}
async function sms(to,body){const{TWILIO_SID:sid,TWILIO_TOKEN:tok,TWILIO_FROM:from}=process.env;if(!sid){console.log(`[sms to ${to}] ${body}`);return}
 try{await fetch(`https://api.twilio.com/2010-04-01/Accounts/${sid}/Messages.json`,{method:'POST',headers:{Authorization:'Basic '+Buffer.from(sid+':'+tok).toString('base64'),'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({To:to,From:from,Body:body})})}catch(e){console.error('sms failed:',e.message)}}
const upload=multer({storage:multer.memoryStorage(),limits:{fileSize:5*1024*1024,files:3}}),OK_MIME=['image/png','image/jpeg','image/webp','application/pdf'];
db.exec(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,name TEXT,email TEXT UNIQUE,hash TEXT,phone TEXT,role TEXT DEFAULT 'user',created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS complaints(id INTEGER PRIMARY KEY,ticket TEXT UNIQUE,user_id INTEGER,category TEXT,priority TEXT,status TEXT DEFAULT 'Submitted',
 title TEXT,description TEXT,location TEXT,response TEXT,responded_by TEXT,responded_at TEXT,created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,admin_id INTEGER,action TEXT,complaint_id INTEGER,at TEXT DEFAULT CURRENT_TIMESTAMP);`);
for(const q of ['ALTER TABLE users ADD COLUMN avatar TEXT','ALTER TABLE users ADD COLUMN address TEXT','ALTER TABLE users ADD COLUMN about TEXT','ALTER TABLE users ADD COLUMN avatar_mime TEXT','ALTER TABLE complaints ADD COLUMN responder_id INTEGER'])try{db.exec(q)}catch{}
const ADMIN_EMAIL=process.env.ADMIN_EMAIL||'admin@portal.local';
if(!db.prepare('SELECT 1 FROM users WHERE role=?').get('admin')){
  const pw=process.env.ADMIN_PASSWORD||crypto.randomBytes(9).toString('base64url');
  db.prepare('INSERT INTO users(name,email,hash,role) VALUES(?,?,?,?)').run('Administrator',ADMIN_EMAIL,bcrypt.hashSync(pw,12),'admin');
  console.log(`\n  First-run admin created\n  email: ${ADMIN_EMAIL}\n  password: ${pw}\n  (change via ADMIN_PASSWORD env before first run)\n`);
}
const app=express();
app.use(helmet({contentSecurityPolicy:{directives:{...helmet.contentSecurityPolicy.getDefaultDirectives(),
 'script-src':["'self'","'unsafe-inline'"],'script-src-attr':["'unsafe-inline'"],'style-src':["'self'","'unsafe-inline'","https://fonts.googleapis.com"],'font-src':["'self'","https://fonts.gstatic.com"],'img-src':["'self'","data:","blob:"]}}}));
app.use(express.json({limit:'50kb'}));app.use(express.static('public'));
app.use('/api/auth',rateLimit({windowMs:15*60e3,max:30,message:{error:'Too many attempts. Try again in 15 minutes.'}}));

const sign=u=>jwt.sign({id:u.id,role:u.role,name:u.name},JWT_SECRET,{expiresIn:'8h'});
const auth=(roles)=>(req,res,next)=>{try{const u=jwt.verify((req.headers.authorization||'').replace('Bearer ',''),JWT_SECRET);if(!db.prepare('SELECT 1 FROM users WHERE id=?').get(u.id))throw 0;
 if(roles&&!roles.includes(u.role))return res.status(403).json({error:'Admins only'});req.user=u;next()}catch{res.status(401).json({error:'Please sign in'})}};
const clean=(s,n)=>String(s||'').trim().slice(0,n);

app.post('/api/auth/register',(req,res)=>{
 const name=clean(req.body.name,80),email=clean(req.body.email,120).toLowerCase(),pw=String(req.body.password||'');
 if(!name||!/^\S+@\S+\.\S+$/.test(email)||pw.length<8)return res.status(400).json({error:'Enter your name, a valid email and a password of 8+ characters.'});
 try{const r=db.prepare('INSERT INTO users(name,email,hash,phone) VALUES(?,?,?,?)').run(name,email,bcrypt.hashSync(pw,12),/^\+?\d{8,15}$/.test(clean(req.body.phone,20))?enc(clean(req.body.phone,20)):null);
  res.json({token:sign({id:r.lastInsertRowid,role:'user',name}),name,role:'user'})}catch(e){const dup=String(e.code).includes('UNIQUE');if(!dup)console.error(e);res.status(dup?409:500).json({error:dup?'That email is already registered.':'Could not create the account.'})}});
app.post('/api/auth/login',(req,res)=>{
 const u=db.prepare('SELECT * FROM users WHERE email=?').get(clean(req.body.email,120).toLowerCase());
 if(!u||!bcrypt.compareSync(String(req.body.password||''),u.hash))return res.status(401).json({error:'Email or password is incorrect.'});
 res.json({token:sign(u),name:u.name,role:u.role})});

app.post('/api/auth/forgot',(req,res)=>{const em=clean(req.body.email,120).toLowerCase(),u=db.prepare('SELECT id FROM users WHERE email=?').get(em);
 if(u){const t=crypto.randomBytes(32).toString('hex');db.prepare('INSERT INTO reset_tokens VALUES(?,?,?)').run(crypto.createHash('sha256').update(t).digest('hex'),u.id,Date.now()+30*60e3);
  email(em,'Reset your Speak Up password',`Open this link within 30 minutes to choose a new password:\n${BASE}/#reset=${t}\n\nIf you did not ask for this, ignore this email.`)}
 res.json({ok:true})});
app.post('/api/auth/reset',(req,res)=>{const h=crypto.createHash('sha256').update(String(req.body.token||'')).digest('hex'),pw=String(req.body.password||''),
 t=db.prepare('SELECT * FROM reset_tokens WHERE hash=? AND expires>?').get(h,Date.now());
 if(!t||pw.length<8)return res.status(400).json({error:'This reset link is invalid or expired, or the password is under 8 characters.'});
 db.prepare('UPDATE users SET hash=? WHERE id=?').run(bcrypt.hashSync(pw,12),t.user_id);db.prepare('DELETE FROM reset_tokens WHERE user_id=?').run(t.user_id);res.json({ok:true})});

const CATS=['Public services','Infrastructure','Safety','Harassment','Billing','Workplace','Other'];
app.post('/api/complaints',auth(['user']),upload.array('files',3),(req,res)=>{
 const b=req.body,title=clean(b.title,120),desc=clean(b.description,3000);
 if(!title||desc.length<20)return res.status(400).json({error:'Add a title and describe the issue in at least 20 characters.'});
 const ticket='GRV-'+crypto.randomBytes(3).toString('hex').toUpperCase(),cat=CATS.includes(b.category)?b.category:'Other',pr=['Low','Medium','High'].includes(b.priority)?b.priority:'Medium';
 const r=db.prepare('INSERT INTO complaints(ticket,user_id,category,priority,title,description,location) VALUES(?,?,?,?,?,?,?)')
  .run(ticket,req.user.id,cat,pr,enc(title),enc(desc),enc(clean(b.location,200)));
 for(const f of req.files||[]){if(!OK_MIME.includes(f.mimetype))continue;const fn=crypto.randomBytes(16).toString('hex')+'.bin';
  fs.writeFileSync(path.join('data/uploads',fn),encBuf(f.buffer),{mode:0o600});
  db.prepare('INSERT INTO attachments(complaint_id,name,mime,path) VALUES(?,?,?,?)').run(r.lastInsertRowid,enc(path.basename(f.originalname).slice(0,100)),f.mimetype,fn)}
 db.prepare("SELECT email FROM users WHERE role='admin'").all().forEach(a=>email(a.email,'New complaint '+ticket,'A new complaint was filed. Sign in to review it.'));
 res.json({ticket})});
app.get('/api/files/:id',auth(),(req,res)=>{const f=db.prepare('SELECT a.*,c.user_id FROM attachments a JOIN complaints c ON c.id=a.complaint_id WHERE a.id=?').get(+req.params.id);
 if(!f||(req.user.role!='admin'&&f.user_id!==req.user.id))return res.status(404).json({error:'File not found'});
 res.type(f.mime).send(decBuf(fs.readFileSync(path.join('data/uploads',f.path))))});
const atts=id=>db.prepare('SELECT id,name,mime FROM attachments WHERE complaint_id=?').all(id).map(a=>({id:a.id,name:dec(a.name),mime:a.mime}));
const shape=r=>({ticket:r.ticket,responder_id:r.responder_id,files:atts(r.id),category:r.category,priority:r.priority,status:r.status,title:dec(r.title),description:dec(r.description),
 location:dec(r.location),response:r.response?dec(r.response):null,responded_by:r.responded_by,responded_at:r.responded_at,created:r.created});
app.get('/api/complaints/mine',auth(['user']),(req,res)=>
 res.json(db.prepare('SELECT * FROM complaints WHERE user_id=? ORDER BY id DESC').all(req.user.id).map(shape)));

// ---- Admin only: complainant identity, locations, full data ----
app.get('/api/admin/complaints',auth(['admin']),(req,res)=>{
 const rows=db.prepare('SELECT c.*,u.name AS uname,u.email AS uemail FROM complaints c JOIN users u ON u.id=c.user_id ORDER BY c.id DESC').all();
 db.prepare('INSERT INTO audit(admin_id,action) VALUES(?,?)').run(req.user.id,'viewed all complaints');
 res.json(rows.map(r=>({...shape(r),complainant:r.uname,email:r.uemail,uid:r.user_id})))});
app.patch('/api/admin/complaints/:ticket',auth(['admin']),(req,res)=>{
 const c=db.prepare('SELECT c.id,c.ticket,u.email,u.phone FROM complaints c JOIN users u ON u.id=c.user_id WHERE c.ticket=?').get(req.params.ticket);if(!c)return res.status(404).json({error:'Not found'});
 const st=['Submitted','In Review','Resolved','Rejected'].includes(req.body.status)?req.body.status:'In Review',resp=clean(req.body.response,3000);
 db.prepare("UPDATE complaints SET status=?,response=?,responded_by=?,responder_id=?,responded_at=datetime('now') WHERE id=?").run(st,resp?enc(resp):null,(db.prepare('SELECT name FROM users WHERE id=?').get(req.user.id)||{}).name||req.user.name,req.user.id,c.id);
 db.prepare('INSERT INTO audit(admin_id,action,complaint_id) VALUES(?,?,?)').run(req.user.id,'responded: '+st,c.id);
 email(c.email,`Update on ${c.ticket}`,`Your complaint ${c.ticket} is now: ${st}. Sign in to read the admin's response.`);
 if(c.phone)sms(dec(c.phone),`Speak Up: ${c.ticket} is now ${st}. Sign in to read the response.`);
 res.json({ok:true})});
app.get('/api/admin/stats',auth(['admin']),(req,res)=>res.json({
 total:db.prepare('SELECT COUNT(*) n FROM complaints').get().n,
 byStatus:db.prepare('SELECT status,COUNT(*) n FROM complaints GROUP BY status').all()}));
// ---- Multiple admin accounts: any admin can add or remove other admins ----
app.get('/api/admin/admins',auth(['admin']),(req,res)=>res.json(db.prepare("SELECT id,name,email,created FROM users WHERE role='admin' ORDER BY id").all()));
app.post('/api/admin/admins',auth(['admin']),(req,res)=>{
 const name=clean(req.body.name,80),email=clean(req.body.email,120).toLowerCase(),pw=String(req.body.password||'');
 if(!name||!/^\S+@\S+\.\S+$/.test(email)||pw.length<8)return res.status(400).json({error:'Enter a name, a valid email and a password of 8+ characters.'});
 try{db.prepare('INSERT INTO users(name,email,hash,role) VALUES(?,?,?,?)').run(name,email,bcrypt.hashSync(pw,12),'admin');
  db.prepare('INSERT INTO audit(admin_id,action) VALUES(?,?)').run(req.user.id,'created admin '+email);res.json({ok:true})}
 catch{res.status(409).json({error:'That email is already registered.'})}});
app.delete('/api/admin/admins/:id',auth(['admin']),(req,res)=>{
 const id=+req.params.id;if(id===req.user.id)return res.status(400).json({error:"You can't remove your own account."});
 const r=db.prepare("DELETE FROM users WHERE id=? AND role='admin'").run(id);if(!r.changes)return res.status(404).json({error:'Admin not found'});
 db.prepare('INSERT INTO audit(admin_id,action) VALUES(?,?)').run(req.user.id,'removed admin #'+id);res.json({ok:true})});
// ---- Personal information (phone, address and notes are encrypted at rest) ----
app.get('/api/me',auth(),(req,res)=>{const u=db.prepare('SELECT name,email,role,phone,address,about,created FROM users WHERE id=?').get(req.user.id);
 res.json({id:req.user.id,name:u.name,email:u.email,role:u.role,created:u.created,phone:u.phone?dec(u.phone):'',address:u.address?dec(u.address):'',about:u.about?dec(u.about):''})});
app.put('/api/me',auth(),(req,res)=>{const b=req.body,u=db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id),
 name=clean(b.name,80),email=clean(b.email,120).toLowerCase(),phone=clean(b.phone,20),addr=clean(b.address,200),about=clean(b.about,500);
 if(!name||!/^\S+@\S+\.\S+$/.test(email))return res.status(400).json({error:'Enter your name and a valid email address.'});
 if(phone&&!/^\+?\d{8,15}$/.test(phone))return res.status(400).json({error:'Enter the mobile number with digits only, for example +919999999999.'});
 if(email!==u.email&&!bcrypt.compareSync(String(b.current_password||''),u.hash))return res.status(403).json({error:'Enter your current password to change your email.'});
 try{db.prepare('UPDATE users SET name=?,email=?,phone=?,address=?,about=? WHERE id=?').run(name,email,phone?enc(phone):null,addr?enc(addr):null,about?enc(about):null,u.id);
  res.json({token:sign({id:u.id,role:u.role,name}),name})}
 catch(e){const dup=String(e.code).includes('UNIQUE');res.status(dup?409:500).json({error:dup?'That email is already registered.':'Could not save your profile.'})}});
app.post('/api/me/password',auth(),(req,res)=>{const u=db.prepare('SELECT hash FROM users WHERE id=?').get(req.user.id),pw=String(req.body.password||'');
 if(!bcrypt.compareSync(String(req.body.current||''),u.hash))return res.status(403).json({error:'Your current password is incorrect.'});
 if(pw.length<8)return res.status(400).json({error:'The new password must be at least 8 characters.'});
 db.prepare('UPDATE users SET hash=? WHERE id=?').run(bcrypt.hashSync(pw,12),req.user.id);res.json({ok:true})});
// ---- Profile pictures: encrypted at rest. Admin photos are visible to any signed-in user; a user's photo only to that user and admins. ----
const isImg=b=>b.length>12&&((b[0]==0x89&&b[1]==0x50&&b[2]==0x4E&&b[3]==0x47)||(b[0]==0xFF&&b[1]==0xD8)||(b.subarray(0,4).toString()=='RIFF'&&b.subarray(8,12).toString()=='WEBP'));
const avUp=multer({storage:multer.memoryStorage(),limits:{fileSize:2*1024*1024,files:1}});
const delAv=id=>{const u=db.prepare('SELECT avatar FROM users WHERE id=?').get(id);if(u&&u.avatar)fs.rmSync(path.join('data/uploads',u.avatar),{force:true})};
app.post('/api/me/avatar',auth(),avUp.single('avatar'),(req,res)=>{const f=req.file;
 if(!f||!isImg(f.buffer))return res.status(400).json({error:'Choose a PNG, JPG or WebP image up to 2 MB.'});
 const mime=f.buffer[0]==0x89?'image/png':f.buffer[0]==0xFF?'image/jpeg':'image/webp';delAv(req.user.id);
 const fn='av-'+crypto.randomBytes(16).toString('hex')+'.bin';fs.writeFileSync(path.join('data/uploads',fn),encBuf(f.buffer),{mode:0o600});
 db.prepare('UPDATE users SET avatar=?,avatar_mime=? WHERE id=?').run(fn,mime,req.user.id);res.json({ok:true})});
app.delete('/api/me/avatar',auth(),(req,res)=>{delAv(req.user.id);db.prepare('UPDATE users SET avatar=NULL,avatar_mime=NULL WHERE id=?').run(req.user.id);res.json({ok:true})});
app.get('/api/avatar/:id',auth(),(req,res)=>{const id=+req.params.id,u=db.prepare('SELECT role,avatar,avatar_mime FROM users WHERE id=?').get(id);
 if(!u||!u.avatar||(u.role!='admin'&&id!==req.user.id&&req.user.role!='admin'))return res.status(204).end();
 res.set('Cache-Control','private, no-store').type(u.avatar_mime).send(decBuf(fs.readFileSync(path.join('data/uploads',u.avatar))))});
app.use((e,req,res,next)=>res.status(400).json({error:e.code=='LIMIT_FILE_SIZE'?'Each file must be under 5 MB.':e.message}));
app.listen(process.env.PORT||3000,()=>console.log('Grievance Portal running on http://localhost:'+(process.env.PORT||3000)));
