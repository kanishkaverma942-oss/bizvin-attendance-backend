const express  = require('express');
const Database = require('better-sqlite3');
const cors     = require('cors');
const crypto   = require('crypto');
const path     = require('path');

const app  = express();
const PORT = process.env.PORT || 3000;

// ── Config (set these in Railway environment variables) ────────
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'changeme';
const OFFICE_SSID    = process.env.OFFICE_SSID    || 'Bizvin LLP';
const OFFICE_SUBNET  = process.env.OFFICE_SUBNET  || '192.168.1.';

// ── Database ───────────────────────────────────────────────────
const db = new Database(path.join(__dirname, 'attendance.db'));

db.exec(`
  CREATE TABLE IF NOT EXISTS devices (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id     TEXT UNIQUE NOT NULL,
    employee_name TEXT NOT NULL,
    registered_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS checkins (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id     TEXT NOT NULL,
    employee_name TEXT NOT NULL,
    checkin_time  TEXT NOT NULL,
    wifi_ssid     TEXT NOT NULL,
    ip_address    TEXT NOT NULL,
    is_hidden     INTEGER NOT NULL DEFAULT 0,
    hidden_at     TEXT,
    hidden_by     TEXT
  );

  CREATE TABLE IF NOT EXISTS admin_sessions (
    token      TEXT PRIMARY KEY,
    created_at TEXT NOT NULL
  );
`);

// ── Middleware ─────────────────────────────────────────────────
app.use(cors());
app.use(express.json());
app.use('/admin', express.static(path.join(__dirname, 'admin-ui')));

// ── Admin auth middleware ──────────────────────────────────────
function adminOnly(req, res, next) {
  const token = req.headers['x-admin-token'];
  if (!token) return res.status(401).json({ error: 'No token' });
  const ok = db.prepare('SELECT 1 FROM admin_sessions WHERE token = ?').get(token);
  if (!ok) return res.status(401).json({ error: 'Invalid token' });
  next();
}

// ══════════════════════════════════════════════════════════════
//  ADMIN ROUTES
// ══════════════════════════════════════════════════════════════

// Login
app.post('/api/admin/login', (req, res) => {
  if (req.body.password !== ADMIN_PASSWORD)
    return res.status(401).json({ error: 'Wrong password' });
  const token = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO admin_sessions (token, created_at) VALUES (?,?)').run(token, new Date().toISOString());
  res.json({ token });
});

// Today's summary
app.get('/api/admin/today', adminOnly, (req, res) => {
  const today = new Date().toISOString().split('T')[0];
  const checkins = db.prepare(`
    SELECT employee_name, checkin_time, ip_address, wifi_ssid
    FROM checkins
    WHERE checkin_time LIKE ? AND is_hidden = 0
    ORDER BY checkin_time ASC
  `).all(`${today}%`);
  const total = db.prepare('SELECT COUNT(*) AS c FROM devices').get().c;
  res.json({ date: today, total_registered: total, checked_in: checkins.length, checkins });
});

// All check-ins (with optional date filter)
app.get('/api/admin/checkins', adminOnly, (req, res) => {
  const { date } = req.query;
  const rows = date
    ? db.prepare('SELECT * FROM checkins WHERE checkin_time LIKE ? ORDER BY checkin_time DESC').all(`${date}%`)
    : db.prepare('SELECT * FROM checkins ORDER BY checkin_time DESC LIMIT 200').all();
  res.json(rows);
});

// Soft-hide an entry (never hard-deletes)
app.patch('/api/admin/checkins/:id/hide', adminOnly, (req, res) => {
  db.prepare(`
    UPDATE checkins SET is_hidden = 1, hidden_at = ?, hidden_by = 'admin'
    WHERE id = ?
  `).run(new Date().toISOString(), req.params.id);
  res.json({ success: true });
});

// All registered devices
app.get('/api/admin/devices', adminOnly, (req, res) => {
  res.json(db.prepare('SELECT * FROM devices ORDER BY registered_at DESC').all());
});

// ══════════════════════════════════════════════════════════════
//  EMPLOYEE ROUTES
// ══════════════════════════════════════════════════════════════

// Register device (first time)
app.post('/api/register', (req, res) => {
  const { device_id, employee_name } = req.body;
  if (!device_id || !employee_name)
    return res.status(400).json({ error: 'device_id and employee_name required' });

  const existing = db.prepare('SELECT * FROM devices WHERE device_id = ?').get(device_id);
  if (existing)
    return res.json({ already_registered: true, employee_name: existing.employee_name });

  db.prepare('INSERT INTO devices (device_id, employee_name, registered_at) VALUES (?,?,?)')
    .run(device_id, employee_name.trim(), new Date().toISOString());

  res.json({ success: true, employee_name: employee_name.trim() });
});

// Check in
app.post('/api/checkin', (req, res) => {
  const { device_id, wifi_ssid, ip_address } = req.body;
  if (!device_id || !wifi_ssid || !ip_address)
    return res.status(400).json({ error: 'Missing fields' });

  // Verify device
  const device = db.prepare('SELECT * FROM devices WHERE device_id = ?').get(device_id);
  if (!device) return res.status(403).json({ error: 'Device not registered' });

  // Server-side network re-check
  if (wifi_ssid !== OFFICE_SSID)
    return res.status(403).json({ error: 'Not on office WiFi' });
  if (!ip_address.startsWith(OFFICE_SUBNET))
    return res.status(403).json({ error: 'IP not on office subnet' });

  // One check-in per device per day
  const today = new Date().toISOString().split('T')[0];
  const dupe  = db.prepare(`
    SELECT * FROM checkins WHERE device_id = ? AND checkin_time LIKE ? AND is_hidden = 0
  `).get(device_id, `${today}%`);

  if (dupe)
    return res.json({ already_checked_in: true, checkin_time: dupe.checkin_time, employee_name: device.employee_name });

  const now = new Date().toISOString();
  db.prepare('INSERT INTO checkins (device_id,employee_name,checkin_time,wifi_ssid,ip_address) VALUES (?,?,?,?,?)')
    .run(device_id, device.employee_name, now, wifi_ssid, ip_address);

  res.json({ success: true, employee_name: device.employee_name, checkin_time: now });
});

// My logs (last 30)
app.get('/api/my-logs/:device_id', (req, res) => {
  const device = db.prepare('SELECT * FROM devices WHERE device_id = ?').get(req.params.device_id);
  if (!device) return res.status(404).json({ error: 'Device not registered' });

  const logs = db.prepare(`
    SELECT id, checkin_time, ip_address, wifi_ssid FROM checkins
    WHERE device_id = ? AND is_hidden = 0
    ORDER BY checkin_time DESC LIMIT 30
  `).all(req.params.device_id);

  res.json({ employee_name: device.employee_name, logs });
});

// Health
app.get('/health', (_, res) => res.json({ ok: true }));

app.listen(PORT, () => console.log(`Bizvin Attendance running on :${PORT}`));
