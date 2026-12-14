'use strict';
require('dotenv').config();
const crypto = require('crypto');
const express = require('express');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const { Pool, types } = require('pg');
types.setTypeParser(20, value => Number(value)); // PostgreSQL BIGINT IDs as JavaScript numbers
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const ExcelJS = require('exceljs');
const PDFDocument = require('pdfkit');
const path = require('path');

if (!process.env.DATABASE_URL) {
  console.error('Missing DATABASE_URL. Set your Neon PostgreSQL connection string.');
  process.exit(1);
}
if (process.env.NODE_ENV === 'production' && (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32)) {
  console.error('Set SESSION_SECRET to a random string of at least 32 characters.');
  process.exit(1);
}

const app = express();
const PORT = Number(process.env.PORT || 3000);
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === 'disable' ? false : { rejectUnauthorized: false },
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 15000
});
const q = (sql, params = []) => pool.query(sql, params);

async function initDb() {
  await q(`CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY, rfid TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('ADMIN','TECHNICIAN')),
    active INTEGER NOT NULL DEFAULT 1, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await q(`CREATE TABLE IF NOT EXISTS items (
    id BIGSERIAL PRIMARY KEY, barcode TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
    date TEXT NOT NULL, condition TEXT NOT NULL, notes TEXT DEFAULT '', created_by BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
  )`);
  await q(`CREATE TABLE IF NOT EXISTS tickets (
    id BIGSERIAL PRIMARY KEY, request TEXT NOT NULL, assignee TEXT NOT NULL,
    priority TEXT NOT NULL CHECK(priority IN ('HIGH','NORMAL','LOW')), date TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN' CHECK(status IN ('OPEN','IN_PROGRESS','COMPLETED')),
    receipt_barcode TEXT NOT NULL UNIQUE, department TEXT NOT NULL, room TEXT NOT NULL,
    phone TEXT NOT NULL, assigned_to BIGINT, created_by BIGINT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY(assigned_to) REFERENCES users(id) ON DELETE SET NULL,
    FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
  )`);
  await q(`CREATE TABLE IF NOT EXISTS activity_logs (
    id BIGSERIAL PRIMARY KEY, user_id BIGINT, user_name TEXT NOT NULL, action TEXT NOT NULL,
    entity_type TEXT NOT NULL, entity_id TEXT, details TEXT DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
  )`);
  await q(`CREATE TABLE IF NOT EXISTS admin_credentials (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    password_hash TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await q(`CREATE TABLE IF NOT EXISTS login_failures (
    rfid TEXT PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await q(`CREATE TABLE IF NOT EXISTS security_events (
    id BIGSERIAL PRIMARY KEY, rfid TEXT NOT NULL DEFAULT '', user_name TEXT NOT NULL DEFAULT '',
    event_type TEXT NOT NULL, details TEXT NOT NULL DEFAULT '', ip_address TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await q(`CREATE TABLE IF NOT EXISTS notifications (id BIGSERIAL PRIMARY KEY,user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,ticket_id BIGINT REFERENCES tickets(id) ON DELETE CASCADE,title TEXT NOT NULL,message TEXT NOT NULL,read_at TIMESTAMPTZ,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await q(`CREATE TABLE IF NOT EXISTS ticket_comments (id BIGSERIAL PRIMARY KEY,ticket_id BIGINT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,user_name TEXT NOT NULL,role TEXT NOT NULL,comment TEXT NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await q(`CREATE TABLE IF NOT EXISTS ticket_history (id BIGSERIAL PRIMARY KEY,ticket_id BIGINT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,user_name TEXT NOT NULL,action TEXT NOT NULL,details TEXT NOT NULL DEFAULT '',created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  const credential = await q('SELECT id FROM admin_credentials WHERE id=1');
  if (!credential.rowCount && process.env.ADMIN_PASSWORD) {
    await q('INSERT INTO admin_credentials (id,password_hash) VALUES (1,$1)', [hashAdminPassword(process.env.ADMIN_PASSWORD)]);
  }
  const { rows } = await q('SELECT COUNT(*)::int AS n FROM users');
  if (!rows[0].n) {
    const rfid = process.env.ADMIN_RFID || '123';
    const name = process.env.ADMIN_NAME || 'Administrator';
    await q("INSERT INTO users (rfid,name,role) VALUES ($1,$2,'ADMIN')", [rfid, name]);
    console.log(`Created initial administrator account. RFID: ${rfid}`);
  }
}

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false }));
app.use(session({
  store: new PgSession({ pool, tableName: 'user_sessions', createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 15 * 60 * 1000 }
}));
app.use(express.static(path.join(__dirname, 'public')));
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: 'draft-7', legacyHeaders: false });
const today = () => new Date().toISOString().slice(0, 10);
const clean = (v, max = 500) => String(v ?? '').trim().slice(0, max);
const digits = v => /^\d{1,30}$/.test(String(v ?? ''));
const validText = (v, max = 500) => typeof v === 'string' && v.trim().length > 0 && v.length <= max;
function hashAdminPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return salt + ':' + derived;
}
function verifyStoredAdminPassword(input, stored) {
  if (typeof input !== 'string' || typeof stored !== 'string') return false;
  const parts = stored.split(':');
  if (parts.length !== 2 || !/^[a-f0-9]{32}$/.test(parts[0]) || !/^[a-f0-9]{128}$/.test(parts[1])) return false;
  const actual = crypto.scryptSync(input, parts[0], 64);
  const expected = Buffer.from(parts[1], 'hex');
  return crypto.timingSafeEqual(actual, expected);
}
function verifyAdminPassword(input, expected) {
  if (typeof input !== 'string' || typeof expected !== 'string') return false;
  const inputBuffer = Buffer.from(input, 'utf8');
  const expectedBuffer = Buffer.from(expected, 'utf8');
  return inputBuffer.length === expectedBuffer.length && crypto.timingSafeEqual(inputBuffer, expectedBuffer);
}
async function recordSecurityEvent(req, eventType, rfid = '', userName = '', details = '') {
  await q('INSERT INTO security_events (rfid,user_name,event_type,details,ip_address) VALUES ($1,$2,$3,$4,$5)',
    [clean(rfid,30), clean(userName,80), clean(eventType,40), clean(details,300), clean(req.ip,64)]);
}
async function registerLoginFailure(req, rfid, details) {
  const result = await q(`INSERT INTO login_failures (rfid,attempts,locked_until,updated_at)
    VALUES ($1,1,NULL,NOW())
    ON CONFLICT (rfid) DO UPDATE SET
      attempts = CASE WHEN login_failures.locked_until IS NOT NULL AND login_failures.locked_until <= NOW()
        THEN 1 ELSE login_failures.attempts + 1 END,
      locked_until = CASE WHEN
        (CASE WHEN login_failures.locked_until IS NOT NULL AND login_failures.locked_until <= NOW()
          THEN 1 ELSE login_failures.attempts + 1 END) >= 5
        THEN NOW() + INTERVAL '15 minutes' ELSE NULL END,
      updated_at = NOW()
    RETURNING attempts, locked_until`, [rfid]);
  await recordSecurityEvent(req, 'LOGIN_FAILED', rfid, '', details);
  if (result.rows[0].locked_until) {
    await recordSecurityEvent(req, 'ACCOUNT_LOCKED', rfid, '', 'RFID locked for 15 minutes after five failed attempts');
  }
  return result.rows[0];
}
async function makeBarcode() {
  for (;;) {
    const code = String(100000000000 + Math.floor(Math.random() * 900000000000));
    const found = await q('SELECT 1 FROM items WHERE barcode=$1 UNION SELECT 1 FROM tickets WHERE receipt_barcode=$1 LIMIT 1', [code]);
    if (!found.rowCount) return code;
  }
}
async function log(req, action, entityType, entityId = '', details = '') {
  const u = req.session.user || null;
  await q('INSERT INTO activity_logs (user_id,user_name,action,entity_type,entity_id,details) VALUES ($1,$2,$3,$4,$5,$6)',
    [u?.id || null, u?.name || 'System', action, entityType, String(entityId), clean(details, 1000)]);
}
function auth(req, res, next) { if (!req.session.user) return res.status(401).json({ error: 'Please sign in.' }); next(); }
function admin(req, res, next) { if (!req.session.user) return res.status(401).json({ error: 'Please sign in.' }); if (req.session.user.role !== 'ADMIN') return res.status(403).json({ error: 'Administrator access required.' }); next(); }

app.post('/api/login', loginLimiter, async (req, res, next) => {
  try {
    const rfid = clean(req.body.rfid, 30);
    if (!digits(rfid)) return res.status(400).json({ error: 'Enter a valid numeric RFID.' });

    const lock = await q('SELECT attempts,locked_until FROM login_failures WHERE rfid=$1', [rfid]);
    if (lock.rowCount && lock.rows[0].locked_until && new Date(lock.rows[0].locked_until) > new Date()) {
      const seconds = Math.max(1, Math.ceil((new Date(lock.rows[0].locked_until) - Date.now()) / 1000));
      await recordSecurityEvent(req, 'LOGIN_BLOCKED', rfid, '', 'Sign-in blocked while RFID lockout is active');
      return res.status(429).json({ error: `This RFID is temporarily locked. Try again in about ${Math.ceil(seconds / 60)} minute(s).` });
    }

    const result = await q('SELECT id,rfid,name,role,active FROM users WHERE rfid=$1', [rfid]);
    const user = result.rows[0];
    if (!user || !user.active) {
      await registerLoginFailure(req, rfid, 'Unknown or disabled RFID');
      return res.status(401).json({ error: 'RFID or password is incorrect, or the account is disabled.' });
    }

    if (user.role === 'ADMIN') {
      const credential = await q('SELECT password_hash FROM admin_credentials WHERE id=1');
      const password = typeof req.body.password === 'string' ? req.body.password : '';
      if (!credential.rowCount || !verifyStoredAdminPassword(password, credential.rows[0].password_hash)) {
        const failure = await registerLoginFailure(req, rfid, 'Incorrect administrator password');
        if (failure.locked_until && new Date(failure.locked_until) > new Date()) {
          return res.status(429).json({ error: 'Too many failed attempts. This RFID is locked for 15 minutes.' });
        }
        return res.status(401).json({ error: 'Administrator password is incorrect.' });
      }
    } else if (typeof req.body.password === 'string' && req.body.password.length > 0) {
      await registerLoginFailure(req, rfid, 'Password entered for technician RFID');
      return res.status(400).json({ error: 'Only administrators can enter a password. Leave the password field blank for technician login.' });
    }

    await q('DELETE FROM login_failures WHERE rfid=$1', [rfid]);
    req.session.regenerate(async err => {
      if (err) return res.status(500).json({ error: 'Could not start session.' });
      try {
        req.session.user = { id: Number(user.id), rfid: user.rfid, name: user.name, role: user.role };
        await q("INSERT INTO activity_logs (user_id,user_name,action,entity_type,details) VALUES ($1,$2,'LOGIN','SESSION','Signed in')", [user.id, user.name]);
        await recordSecurityEvent(req, 'LOGIN_SUCCESS', user.rfid, user.name, 'Successful sign-in');
        req.session.save(e => e ? res.status(500).json({ error: 'Could not save session.' }) : res.json({ user: req.session.user }));
      } catch (e) { next(e); }
    });
  } catch (e) { next(e); }
});
app.post('/api/admin/change-password', admin, async (req, res, next) => {
  try {
    const currentPassword = typeof req.body.currentPassword === 'string' ? req.body.currentPassword : '';
    const newPassword = typeof req.body.newPassword === 'string' ? req.body.newPassword : '';
    if (newPassword.length < 12 || newPassword.length > 128) {
      return res.status(400).json({ error: 'New password must be at least 12 characters and no more than 128 characters.' });
    }
    const credential = await q('SELECT password_hash FROM admin_credentials WHERE id=1');
    if (!credential.rowCount || !verifyStoredAdminPassword(currentPassword, credential.rows[0].password_hash)) {
      return res.status(401).json({ error: 'Current administrator password is incorrect.' });
    }
    await q('UPDATE admin_credentials SET password_hash=$1, updated_at=NOW() WHERE id=1', [hashAdminPassword(newPassword)]);
    await log(req, 'CHANGE_PASSWORD', 'ADMIN_SECURITY', req.session.user.id, 'Administrator password changed');
    res.json({ ok: true, message: 'Administrator password changed successfully. Use the new password next time you sign in.' });
  } catch (e) { next(e); }
});
app.post('/api/logout', auth, async (req, res, next) => { try { await q("INSERT INTO activity_logs (user_id,user_name,action,entity_type,details) VALUES ($1,$2,'LOGOUT','SESSION','Signed out')", [req.session.user.id, req.session.user.name]); await recordSecurityEvent(req, 'LOGOUT', req.session.user.rfid, req.session.user.name, 'User signed out'); req.session.destroy(() => res.json({ ok: true })); } catch (e) { next(e); } });
app.get('/api/me', (req, res) => res.json({ user: req.session.user || null }));

app.get('/api/dashboard', auth, async (req, res, next) => { try {
  const isAdmin = req.session.user.role === 'ADMIN';
  const stats = isAdmin ? await q(`SELECT (SELECT COUNT(*) FROM tickets)::int AS tickets,(SELECT COUNT(*) FROM tickets WHERE status='OPEN')::int AS open,(SELECT COUNT(*) FROM tickets WHERE status='IN_PROGRESS')::int AS progress,(SELECT COUNT(*) FROM tickets WHERE status='COMPLETED')::int AS completed,(SELECT COUNT(*) FROM items)::int AS items,(SELECT COUNT(*) FROM users WHERE active=1)::int AS users`) : await q(`SELECT COUNT(*)::int AS tickets,COUNT(*) FILTER (WHERE status='OPEN')::int AS open,COUNT(*) FILTER (WHERE status='IN_PROGRESS')::int AS progress,COUNT(*) FILTER (WHERE status='COMPLETED')::int AS completed,0::int AS items,0::int AS users FROM tickets WHERE assigned_to=$1`,[req.session.user.id]);
  const recent = isAdmin ? await q('SELECT t.*,u.name AS technician_name FROM tickets t LEFT JOIN users u ON u.id=t.assigned_to ORDER BY t.id DESC LIMIT 7') : await q('SELECT t.*,u.name AS technician_name FROM tickets t LEFT JOIN users u ON u.id=t.assigned_to WHERE t.assigned_to=$1 ORDER BY t.id DESC LIMIT 7',[req.session.user.id]);
  res.json({ stats: stats.rows[0], recent: recent.rows });
} catch (e) { next(e); } });

app.get('/api/users', admin, async (req,res,next)=>{try{res.json((await q('SELECT id,rfid,name,role,active,created_at FROM users ORDER BY id DESC')).rows);}catch(e){next(e);}});
app.post('/api/users', admin, async (req,res,next)=>{try{
  const rfid=clean(req.body.rfid,30),name=clean(req.body.name,80),role=clean(req.body.role,20);
  if(!digits(rfid)||rfid==='0'||!validText(name,80)||!['ADMIN','TECHNICIAN'].includes(role)) return res.status(400).json({error:'Check the RFID, name and role.'});
  const result=await q('INSERT INTO users (rfid,name,role) VALUES ($1,$2,$3) RETURNING id',[rfid,name,role]);
  await log(req,'CREATE','RFID',result.rows[0].id,`${name} (${role})`);res.json({ok:true});
}catch(e){if(e.code==='23505')return res.status(409).json({error:'That RFID is already registered.'});next(e);}});
app.delete('/api/users/:id',admin,async(req,res,next)=>{try{
  const id=Number(req.params.id),target=(await q('SELECT * FROM users WHERE id=$1',[id])).rows[0];
  if(!target)return res.status(404).json({error:'Account not found.'});
  if(Number(target.id)===Number(req.session.user.id))return res.status(400).json({error:'You cannot delete your active account.'});
  const count=(await q('SELECT COUNT(*)::int AS n FROM users WHERE active=1')).rows[0].n;
  if(count<=1)return res.status(400).json({error:'The last active account cannot be removed.'});
  await q('UPDATE users SET active=0 WHERE id=$1',[id]);await log(req,'DISABLE','RFID',id,target.name);res.json({ok:true});
}catch(e){next(e);}});

app.get('/api/items',auth,async(req,res,next)=>{try{res.json((await q('SELECT i.*,u.name AS created_by_name FROM items i LEFT JOIN users u ON u.id=i.created_by ORDER BY i.id DESC')).rows);}catch(e){next(e);}});
app.post('/api/items',admin,async(req,res,next)=>{try{
  const name=clean(req.body.name,120),date=clean(req.body.date,10)||today(),condition=clean(req.body.condition,40),notes=clean(req.body.notes,1000);
  if(!validText(name,120)||!/^\d{4}-\d{2}-\d{2}$/.test(date)||!validText(condition,40))return res.status(400).json({error:'Enter a valid item name, date and condition.'});
  const code=await makeBarcode();const result=await q('INSERT INTO items (barcode,name,date,condition,notes,created_by) VALUES ($1,$2,$3,$4,$5,$6) RETURNING *',[code,name,date,condition,notes,req.session.user.id]);
  await log(req,'CREATE','ITEM',result.rows[0].id,`${name} / ${code}`);res.json(result.rows[0]);
}catch(e){next(e);}});
app.delete('/api/items/:id',admin,async(req,res,next)=>{try{const id=Number(req.params.id),item=(await q('SELECT * FROM items WHERE id=$1',[id])).rows[0];if(!item)return res.status(404).json({error:'Item not found.'});await q('DELETE FROM items WHERE id=$1',[id]);await log(req,'DELETE','ITEM',id,item.name);res.json({ok:true});}catch(e){next(e);}});
app.get('/api/items/scan/:code',auth,async(req,res,next)=>{try{const item=(await q('SELECT * FROM items WHERE barcode=$1',[clean(req.params.code,30)])).rows[0];if(!item)return res.status(404).json({error:'No registered item matches that barcode.'});res.json(item);}catch(e){next(e);}});

app.get('/api/tickets',auth,async(req,res,next)=>{try{const u=req.session.user;const sql=u.role==='ADMIN'?'SELECT t.*,u.name AS technician_name FROM tickets t LEFT JOIN users u ON u.id=t.assigned_to ORDER BY t.id DESC':`SELECT t.*,u.name AS technician_name FROM tickets t LEFT JOIN users u ON u.id=t.assigned_to WHERE t.created_by=$1 OR t.assigned_to=$1 OR (t.assigned_to IS NULL AND t.status<>'COMPLETED') ORDER BY t.id DESC`;const params=u.role==='ADMIN'?[]:[u.id];res.json((await q(sql,params)).rows);}catch(e){next(e);}});
app.post('/api/tickets',auth,async(req,res,next)=>{try{
  const department=clean(req.body.department,80),room=clean(req.body.room,40),phone=clean(req.body.phone,30),request=clean(req.body.request,1500),priority=clean(req.body.priority,10);
  if(!validText(department,80)||!validText(room,40)||!/^[-+() 0-9]{7,30}$/.test(phone)||!validText(request,1500)||!['HIGH','NORMAL','LOW'].includes(priority))return res.status(400).json({error:'Please check all ticket fields.'});
  const assignedTo=req.session.user.role==='ADMIN'?(Number(req.body.assignedTo)||null):null;
  if(assignedTo&&!(await q("SELECT 1 FROM users WHERE id=$1 AND role='TECHNICIAN' AND active=1",[assignedTo])).rowCount)return res.status(400).json({error:'Selected technician is not available.'});
  const code=await makeBarcode();const result=await q(`INSERT INTO tickets (request,assignee,priority,date,status,receipt_barcode,department,room,phone,assigned_to,created_by) VALUES ($1,$2,$3,$4,'OPEN',$5,$6,$7,$8,$9,$10) RETURNING *`,[request,req.session.user.name,priority,today(),code,department,room,phone,assignedTo,req.session.user.id]);
  await log(req,'CREATE','TICKET',result.rows[0].id,`New ticket / ${department} / ${priority}`);
  await q('INSERT INTO ticket_history (ticket_id,user_id,user_name,action,details) VALUES ($1,$2,$3,$4,$5)',[result.rows[0].id,req.session.user.id,req.session.user.name,'TICKET_CREATED','Ticket created with '+priority+' priority']);
  if(assignedTo) await q('INSERT INTO notifications (user_id,ticket_id,title,message) VALUES ($1,$2,$3,$4)',[assignedTo,result.rows[0].id,'New ticket assigned','Ticket #'+result.rows[0].id+' has been assigned to you.']);
   if(req.session.user.role==='TECHNICIAN'){const admins=await q("SELECT id FROM users WHERE role='ADMIN' AND active=1");for(const person of admins.rows)await q('INSERT INTO notifications (user_id,ticket_id,title,message) VALUES ($1,$2,$3,$4)',[person.id,result.rows[0].id,'Ticket created by technician','Ticket #'+result.rows[0].id+' was created by '+req.session.user.name+'.']);}
  res.json(result.rows[0]);
}catch(e){next(e);}});
app.post('/api/tickets/:id/claim',auth,async(req,res,next)=>{try{
  if(req.session.user.role!=='TECHNICIAN')return res.status(403).json({error:'Only technicians can claim available tickets.'});
  const id=Number(req.params.id);
  if(!Number.isSafeInteger(id)||id<1)return res.status(400).json({error:'Invalid ticket ID.'});
  const claimed=await q("UPDATE tickets SET assigned_to=$1,updated_at=NOW() WHERE id=$2 AND assigned_to IS NULL AND status<>'COMPLETED' RETURNING *",[req.session.user.id,id]);
  if(!claimed.rowCount)return res.status(409).json({error:'This ticket is no longer available. Refresh the list and try another.'});
  await q('INSERT INTO ticket_history (ticket_id,user_id,user_name,action,details) VALUES ($1,$2,$3,$4,$5)',[id,req.session.user.id,req.session.user.name,'TICKET_CLAIMED','Claimed by '+req.session.user.name]);
  await log(req,'CLAIM','TICKET',id,'Technician claimed an available ticket');
  const admins=await q("SELECT id FROM users WHERE role='ADMIN' AND active=1");
  for(const person of admins.rows)await q('INSERT INTO notifications (user_id,ticket_id,title,message) VALUES ($1,$2,$3,$4)',[person.id,id,'Available ticket claimed','Ticket #'+id+' was claimed by '+req.session.user.name+'.']);
  res.json(claimed.rows[0]);
}catch(e){next(e);}});
app.patch('/api/tickets/:id',auth,async(req,res,next)=>{try{
  const id=Number(req.params.id),ticket=(await q('SELECT * FROM tickets WHERE id=$1',[id])).rows[0];if(!ticket)return res.status(404).json({error:'Ticket not found.'});
  if(req.session.user.role!=='ADMIN'&&Number(ticket.created_by)!==Number(req.session.user.id)&&Number(ticket.assigned_to)!==Number(req.session.user.id))return res.status(403).json({error:'You cannot update this ticket.'});
  const status=clean(req.body.status,20);if(!['OPEN','IN_PROGRESS','COMPLETED'].includes(status))return res.status(400).json({error:'Invalid ticket status.'});
  const assignedTo=req.body.assignedTo===undefined?ticket.assigned_to:(Number(req.body.assignedTo)||null);
  if(req.session.user.role!=='ADMIN'&&Number(assignedTo||0)!==Number(ticket.assigned_to||0))return res.status(403).json({error:'Only administrators can reassign tickets.'});
  if(assignedTo&&!(await q("SELECT 1 FROM users WHERE id=$1 AND role='TECHNICIAN' AND active=1",[assignedTo])).rowCount)return res.status(400).json({error:'Technician not found.'});
  const oldAssignee=Number(ticket.assigned_to||0),newAssignee=Number(assignedTo||0);
  await q('UPDATE tickets SET status=$1,assigned_to=$2,updated_at=NOW() WHERE id=$3',[status,assignedTo,id]);
  if(ticket.status!==status){await q('INSERT INTO ticket_history (ticket_id,user_id,user_name,action,details) VALUES ($1,$2,$3,$4,$5)',[id,req.session.user.id,req.session.user.name,'STATUS_CHANGED','Status changed from '+ticket.status+' to '+status]);await log(req,'UPDATE','TICKET',id,'Status: '+ticket.status+' → '+status);}
  if(oldAssignee!==newAssignee){const tech=newAssignee?(await q('SELECT name FROM users WHERE id=$1',[newAssignee])).rows[0]:null;await q('INSERT INTO ticket_history (ticket_id,user_id,user_name,action,details) VALUES ($1,$2,$3,$4,$5)',[id,req.session.user.id,req.session.user.name,'ASSIGNMENT_CHANGED',tech?'Assigned to '+tech.name:'Ticket unassigned']);if(newAssignee)await q('INSERT INTO notifications (user_id,ticket_id,title,message) VALUES ($1,$2,$3,$4)',[newAssignee,id,'Ticket assigned to you','Ticket #'+id+' has been assigned to you.']);}
  if(status==='COMPLETED'&&ticket.status!=='COMPLETED'){const admins=await q("SELECT id FROM users WHERE role='ADMIN' AND active=1");for(const person of admins.rows)await q('INSERT INTO notifications (user_id,ticket_id,title,message) VALUES ($1,$2,$3,$4)',[person.id,id,'Ticket completed','Ticket #'+id+' was marked complete by '+req.session.user.name+'.']);}
  res.json((await q('SELECT * FROM tickets WHERE id=$1',[id])).rows[0]);
}catch(e){next(e);}});
app.get('/api/receipts/:code',auth,async(req,res,next)=>{try{const t=(await q('SELECT * FROM tickets WHERE receipt_barcode=$1',[clean(req.params.code,30)])).rows[0];if(!t)return res.status(404).json({error:'No saved receipt matches that barcode.'});if(req.session.user.role!=='ADMIN'&&Number(t.created_by)!==Number(req.session.user.id)&&Number(t.assigned_to)!==Number(req.session.user.id))return res.status(403).json({error:'You cannot view this receipt.'});res.json(t);}catch(e){next(e);}});
app.get('/api/technicians',auth,async(req,res,next)=>{try{res.json((await q("SELECT id,name FROM users WHERE role='TECHNICIAN' AND active=1 ORDER BY name")).rows);}catch(e){next(e);}});
app.get('/api/notifications',auth,async(req,res,next)=>{try{res.json((await q('SELECT id,ticket_id,title,message,read_at,created_at FROM notifications WHERE user_id=$1 ORDER BY id DESC LIMIT 40',[req.session.user.id])).rows);}catch(e){next(e);}});
app.patch('/api/notifications/:id/read',auth,async(req,res,next)=>{try{await q('UPDATE notifications SET read_at=NOW() WHERE id=$1 AND user_id=$2',[Number(req.params.id),req.session.user.id]);res.json({ok:true});}catch(e){next(e);}});
async function ticketAccess(req,id){const ticket=(await q('SELECT * FROM tickets WHERE id=$1',[id])).rows[0];if(!ticket)return {ticket:null,allowed:false};const u=req.session.user;return {ticket,allowed:u.role==='ADMIN'||Number(ticket.created_by)===Number(u.id)||Number(ticket.assigned_to)===Number(u.id)};}
app.get('/api/tickets/:id/comments',auth,async(req,res,next)=>{try{const a=await ticketAccess(req,Number(req.params.id));if(!a.ticket)return res.status(404).json({error:'Ticket not found.'});if(!a.allowed)return res.status(403).json({error:'You cannot view this ticket.'});res.json((await q('SELECT id,user_name,role,comment,created_at FROM ticket_comments WHERE ticket_id=$1 ORDER BY id ASC',[a.ticket.id])).rows);}catch(e){next(e);}});
app.post('/api/tickets/:id/comments',auth,async(req,res,next)=>{try{const a=await ticketAccess(req,Number(req.params.id));if(!a.ticket)return res.status(404).json({error:'Ticket not found.'});if(!a.allowed)return res.status(403).json({error:'You cannot comment on this ticket.'});const comment=clean(req.body.comment,1200);if(!validText(comment,1200))return res.status(400).json({error:'Write a comment of up to 1,200 characters.'});const r=await q('INSERT INTO ticket_comments (ticket_id,user_id,user_name,role,comment) VALUES ($1,$2,$3,$4,$5) RETURNING id,user_name,role,comment,created_at',[a.ticket.id,req.session.user.id,req.session.user.name,req.session.user.role,comment]);await q('INSERT INTO ticket_history (ticket_id,user_id,user_name,action,details) VALUES ($1,$2,$3,$4,$5)',[a.ticket.id,req.session.user.id,req.session.user.name,'COMMENT_ADDED','Added a progress note']);res.json(r.rows[0]);}catch(e){next(e);}});
app.get('/api/tickets/:id/history',auth,async(req,res,next)=>{try{const a=await ticketAccess(req,Number(req.params.id));if(!a.ticket)return res.status(404).json({error:'Ticket not found.'});if(!a.allowed)return res.status(403).json({error:'You cannot view this ticket.'});res.json((await q('SELECT id,user_name,action,details,created_at FROM ticket_history WHERE ticket_id=$1 ORDER BY id DESC LIMIT 100',[a.ticket.id])).rows);}catch(e){next(e);}});
app.get('/api/logs',admin,async(req,res,next)=>{try{res.json((await q('SELECT * FROM activity_logs ORDER BY id DESC LIMIT 500')).rows);}catch(e){next(e);}});
app.get('/api/admin/security-events',admin,async(req,res,next)=>{try{res.json((await q('SELECT id,rfid,user_name,event_type,details,ip_address,created_at FROM security_events ORDER BY id DESC LIMIT 200')).rows);}catch(e){next(e);}});

app.get('/api/export/:type.xlsx',admin,async(req,res,next)=>{try{
  const type=req.params.type,configs={tickets:{sql:'SELECT id,request,assignee,priority,date,status,receipt_barcode,department,room,phone FROM tickets ORDER BY id DESC',title:'Service Tickets'},items:{sql:'SELECT barcode,name,date,condition,notes FROM items ORDER BY id DESC',title:'Asset Inventory'},users:{sql:'SELECT rfid,name,role,active,created_at FROM users ORDER BY id DESC',title:'RFID Accounts'},logs:{sql:'SELECT user_name,action,entity_type,entity_id,details,created_at FROM activity_logs ORDER BY id DESC',title:'Activity Logs'}};
  if(!configs[type])return res.status(404).json({error:'Unknown report.'});const rows=(await q(configs[type].sql)).rows;const wb=new ExcelJS.Workbook(),ws=wb.addWorksheet(configs[type].title);ws.columns=rows.length?Object.keys(rows[0]).map(k=>({header:k.toUpperCase().replaceAll('_',' '),key:k,width:Math.max(16,k.length+4)})):[{header:'NO RECORDS',key:'empty',width:20}];ws.addRows(rows);ws.getRow(1).font={bold:true,color:{argb:'FFFFFFFF'}};ws.getRow(1).fill={type:'pattern',pattern:'solid',fgColor:{argb:'FF1D3760'}};ws.views=[{state:'frozen',ySplit:1}];res.setHeader('Content-Type','application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');res.setHeader('Content-Disposition',`attachment; filename="${type}-report-${today()}.xlsx"`);await wb.xlsx.write(res);res.end();
}catch(e){next(e);}});
app.get('/api/export/:type.pdf',admin,async(req,res,next)=>{try{
  const type=req.params.type,configs={tickets:{sql:'SELECT id,request,assignee,priority,date,status,department,room,phone FROM tickets ORDER BY id DESC',title:'Service Tickets'},items:{sql:'SELECT barcode,name,date,condition FROM items ORDER BY id DESC',title:'Asset Inventory'},users:{sql:'SELECT rfid,name,role,active FROM users ORDER BY id DESC',title:'RFID Accounts'},logs:{sql:'SELECT user_name,action,entity_type,entity_id,details,created_at FROM activity_logs ORDER BY id DESC',title:'Activity Logs'}};
  if(!configs[type])return res.status(404).json({error:'Unknown report.'});const rows=(await q(configs[type].sql)).rows;const doc=new PDFDocument({size:'A4',margin:40,layout:'landscape'});res.setHeader('Content-Type','application/pdf');res.setHeader('Content-Disposition',`attachment; filename="${type}-report-${today()}.pdf"`);doc.pipe(res);doc.fontSize(18).fillColor('#172b4d').text('IT SERVICE DESK',{continued:true}).fontSize(10).fillColor('#64748b').text('     MANAGEMENT REPORT');doc.moveDown(.4);doc.fontSize(15).fillColor('#172b4d').text(configs[type].title);doc.fontSize(9).fillColor('#64748b').text(`Generated ${new Date().toLocaleString()}  |  Records: ${rows.length}`);doc.moveDown();
  if(!rows.length)doc.text('No records found.');else{const keys=Object.keys(rows[0]),usable=doc.page.width-doc.page.margins.left-doc.page.margins.right,colW=usable/keys.length;const drawHeader=()=>{const y=doc.y;keys.forEach((k,i)=>doc.fontSize(7).fillColor('#fff').rect(doc.page.margins.left+i*colW,y,colW,24).fill('#1d3760').fillColor('#fff').text(k.replaceAll('_',' ').toUpperCase(),doc.page.margins.left+i*colW+4,y+7,{width:colW-8,height:12,ellipsis:true}));doc.y=y+28;};drawHeader();rows.forEach(row=>{const maxH=Math.max(...keys.map(k=>doc.heightOfString(String(row[k]??''),{width:colW-8,fontSize:7})))+10;if(doc.y+maxH>doc.page.height-doc.page.margins.bottom){doc.addPage();drawHeader();}const y=doc.y;keys.forEach((k,i)=>{doc.rect(doc.page.margins.left+i*colW,y,colW,maxH).stroke('#dce3ed');doc.fontSize(7).fillColor('#243247').text(String(row[k]??''),doc.page.margins.left+i*colW+4,y+5,{width:colW-8,height:maxH-8,ellipsis:true});});doc.y=y+maxH;});}doc.end();
}catch(e){next(e);}});
app.get('/api/health',async(req,res)=>{try{await q('SELECT 1');res.json({ok:true,storage:'PostgreSQL'});}catch(e){res.status(503).json({ok:false,error:'Database unavailable'});}});
app.use((err,req,res,next)=>{console.error(err);if(res.headersSent)return next(err);res.status(500).json({error:'Server error. Check the server logs.'});});

initDb().then(()=>app.listen(PORT,'0.0.0.0',()=>console.log(`IT Service Desk running on port ${PORT}`))).catch(err=>{console.error('Database initialization failed:',err);process.exit(1);});
