// ============================================================
// VIMA LOGÍSTICA — Backend API
// Node.js + Express + MySQL2
// ============================================================

require('dotenv').config();
const express  = require('express');
const mysql    = require('mysql2/promise');
const cors     = require('cors');
const crypto   = require('crypto');

const app  = express();
const PORT = process.env.PORT || 3000;

// ------------------------------------------------------------
// MIDDLEWARE
// ------------------------------------------------------------
app.use(cors({
  origin: process.env.FRONTEND_URL || '*',
  credentials: true
}));
app.use(express.json({ limit: '10mb' }));

// ------------------------------------------------------------
// CONEXIÓN BASE DE DATOS
// ------------------------------------------------------------
const pool = mysql.createPool({
  host:               process.env.DB_HOST     || 'localhost',
  port:               parseInt(process.env.DB_PORT || '3306'),
  user:               process.env.DB_USER     || 'root',
  password:           process.env.DB_PASSWORD || '',
  database:           process.env.DB_NAME     || 'vima_nominas',
  waitForConnections: true,
  connectionLimit:    10,
  charset:            'utf8mb4'
});

// Test conexión al arrancar
pool.getConnection()
  .then(conn => { console.log('✅ Base de datos conectada'); conn.release(); })
  .catch(err  => console.error('❌ Error DB:', err.message));

// ------------------------------------------------------------
// HELPERS
// ------------------------------------------------------------
function sha256(str) {
  return crypto.createHash('sha256').update(str).digest('hex');
}

function generateToken() {
  return crypto.randomBytes(32).toString('hex');
}

// Middleware de autenticación
async function auth(req, res, next) {
  const token = req.headers['authorization']?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'No autenticado' });

  const [rows] = await pool.query(
    'SELECT s.*, u.id as uid, u.nombre, u.usuario, u.rol FROM sesiones s JOIN usuarios u ON u.id = s.usuario_id WHERE s.token = ? AND s.expira_en > NOW()',
    [token]
  );
  if (!rows.length) return res.status(401).json({ error: 'Sesión expirada' });

  req.user = { id: rows[0].uid, nombre: rows[0].nombre, usuario: rows[0].usuario, rol: rows[0].rol };
  next();
}

// Middleware solo admin
function adminOnly(req, res, next) {
  if (req.user?.rol !== 'Admin') return res.status(403).json({ error: 'Solo administradores' });
  next();
}

// ------------------------------------------------------------
// RUTAS — AUTH
// ------------------------------------------------------------

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { usuario, password } = req.body;
    if (!usuario || !password) return res.status(400).json({ error: 'Faltan datos' });

    const hash = sha256(password);
    const [rows] = await pool.query(
      'SELECT * FROM usuarios WHERE usuario = ? AND password = ?',
      [usuario, hash]
    );
    if (!rows.length) return res.status(401).json({ error: 'Usuario o contraseña incorrectos' });

    const u = rows[0];
    const token    = generateToken();
    const expiraEn = new Date(Date.now() + 8 * 60 * 60 * 1000); // 8 horas

    await pool.query(
      'INSERT INTO sesiones (usuario_id, token, expira_en) VALUES (?, ?, ?)',
      [u.id, token, expiraEn]
    );

    res.json({ token, usuario: { id: u.id, nombre: u.nombre, usuario: u.usuario, rol: u.rol } });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/auth/logout
app.post('/api/auth/logout', auth, async (req, res) => {
  const token = req.headers['authorization']?.replace('Bearer ', '');
  await pool.query('DELETE FROM sesiones WHERE token = ?', [token]);
  res.json({ ok: true });
});

// GET /api/auth/me
app.get('/api/auth/me', auth, (req, res) => {
  res.json(req.user);
});

// ------------------------------------------------------------
// RUTAS — USUARIOS
// ------------------------------------------------------------

// GET /api/usuarios
app.get('/api/usuarios', auth, async (req, res) => {
  try {
    const [rows] = await pool.query('SELECT id, nombre, usuario, rol, creado_en FROM usuarios ORDER BY nombre');
    res.json(rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// POST /api/usuarios
app.post('/api/usuarios', auth, adminOnly, async (req, res) => {
  try {
    const { nombre, usuario, password, rol } = req.body;
    if (!nombre || !usuario || !password) return res.status(400).json({ error: 'Faltan datos obligatorios' });

    const [exist] = await pool.query('SELECT id FROM usuarios WHERE usuario = ?', [usuario]);
    if (exist.length) return res.status(400).json({ error: 'El usuario ya existe' });

    const [result] = await pool.query(
      'INSERT INTO usuarios (nombre, usuario, password, rol) VALUES (?, ?, ?, ?)',
      [nombre, usuario, sha256(password), rol || 'RRHH']
    );
    res.json({ id: result.insertId, nombre, usuario, rol: rol || 'RRHH' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// PUT /api/usuarios/:id
app.put('/api/usuarios/:id', auth, adminOnly, async (req, res) => {
  try {
    const { nombre, usuario, password, rol } = req.body;
    const id = req.params.id;

    const [exist] = await pool.query('SELECT id FROM usuarios WHERE usuario = ? AND id != ?', [usuario, id]);
    if (exist.length) return res.status(400).json({ error: 'El usuario ya existe' });

    if (password) {
      await pool.query('UPDATE usuarios SET nombre=?, usuario=?, password=?, rol=? WHERE id=?',
        [nombre, usuario, sha256(password), rol, id]);
    } else {
      await pool.query('UPDATE usuarios SET nombre=?, usuario=?, rol=? WHERE id=?',
        [nombre, usuario, rol, id]);
    }
    res.json({ ok: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// DELETE /api/usuarios/:id
app.delete('/api/usuarios/:id', auth, adminOnly, async (req, res) => {
  try {
    if (parseInt(req.params.id) === req.user.id)
      return res.status(400).json({ error: 'No podés eliminar tu propio usuario' });
    await pool.query('DELETE FROM usuarios WHERE id = ?', [req.params.id]);
    res.json({ ok: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ------------------------------------------------------------
// RUTAS — ÁREAS
// ------------------------------------------------------------

// GET /api/areas
app.get('/api/areas', auth, async (req, res) => {
  try {
    const [rows] = await pool.query('SELECT * FROM areas ORDER BY nombre');
    res.json(rows.map(r => r.nombre));
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// POST /api/areas
app.post('/api/areas', auth, adminOnly, async (req, res) => {
  try {
    const { nombre } = req.body;
    await pool.query('INSERT IGNORE INTO areas (nombre) VALUES (?)', [nombre]);
    res.json({ ok: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// DELETE /api/areas/:nombre
app.delete('/api/areas/:nombre', auth, adminOnly, async (req, res) => {
  try {
    const nombre = decodeURIComponent(req.params.nombre);
    const [emp] = await pool.query('SELECT COUNT(*) as c FROM empleados WHERE area = ?', [nombre]);
    if (emp[0].c > 0) return res.status(400).json({ error: `El área tiene ${emp[0].c} empleado(s) asignado(s)` });
    await pool.query('DELETE FROM areas WHERE nombre = ?', [nombre]);
    res.json({ ok: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ------------------------------------------------------------
// RUTAS — EMPLEADOS
// ------------------------------------------------------------

// GET /api/empleados
app.get('/api/empleados', auth, async (req, res) => {
  try {
    const [emps] = await pool.query('SELECT * FROM empleados ORDER BY apellido, nombre');
    const [hors] = await pool.query('SELECT * FROM horarios');
    const [hist] = await pool.query('SELECT * FROM historial_sueldos ORDER BY fecha DESC');

    const result = emps.map(e => {
      const horarios = {};
      const dias = ['lunes','martes','miercoles','jueves','viernes','sabado','domingo'];
      dias.forEach(d => { horarios[d] = { activo: false, entrada: '', salida: '' }; });

      hors.filter(h => h.empleado_id === e.id).forEach(h => {
        horarios[h.dia] = {
          activo:  !!h.activo,
          entrada: h.entrada ? h.entrada.substring(0, 5) : '',
          salida:  h.salida  ? h.salida.substring(0, 5)  : ''
        };
      });

      return {
        ...e,
        fnac:     e.fnac     ? e.fnac.toISOString().split('T')[0]     : '',
        fingreso: e.fingreso ? e.fingreso.toISOString().split('T')[0] : '',
        fbaja:    e.fbaja    ? e.fbaja.toISOString().split('T')[0]    : '',
        activo:   !!e.activo,
        horarios,
        historialSueldos: hist.filter(h => h.empleado_id === e.id).map(h => ({
          fecha:           h.fecha.toISOString().split('T')[0],
          sueldoAnterior:  parseFloat(h.sueldo_anterior),
          sueldoNuevo:     parseFloat(h.sueldo_nuevo),
          motivo:          h.motivo
        }))
      };
    });

    res.json(result);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// POST /api/empleados
app.post('/api/empleados', auth, adminOnly, async (req, res) => {
  try {
    const e = req.body;
    const [r] = await pool.query(
      `INSERT INTO empleados (nombre, apellido, dni, cel, cbu, fnac, fingreso, fbaja, area, ciudad, sueldo, moneda, activo)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [e.nombre, e.apellido, e.dni||null, e.cel||null, e.cbu||null,
       e.fnac||null, e.fingreso||null, e.fbaja||null,
       e.area, e.ciudad, e.sueldo||0, e.moneda||'ARS', e.activo ? 1 : 0]
    );
    const empId = r.insertId;
    await _saveHorarios(empId, e.horarios);
    res.json({ id: empId });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// PUT /api/empleados/:id
app.put('/api/empleados/:id', auth, adminOnly, async (req, res) => {
  try {
    const e  = req.body;
    const id = req.params.id;
    await pool.query(
      `UPDATE empleados SET nombre=?, apellido=?, dni=?, cel=?, cbu=?, fnac=?, fingreso=?, fbaja=?,
       area=?, ciudad=?, sueldo=?, moneda=?, activo=? WHERE id=?`,
      [e.nombre, e.apellido, e.dni||null, e.cel||null, e.cbu||null,
       e.fnac||null, e.fingreso||null, e.fbaja||null,
       e.area, e.ciudad, e.sueldo||0, e.moneda||'ARS', e.activo ? 1 : 0, id]
    );
    await _saveHorarios(id, e.horarios);
    res.json({ ok: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

async function _saveHorarios(empId, horarios) {
  if (!horarios) return;
  const dias = ['lunes','martes','miercoles','jueves','viernes','sabado','domingo'];
  for (const dia of dias) {
    const h = horarios[dia] || {};
    await pool.query(
      `INSERT INTO horarios (empleado_id, dia, activo, entrada, salida)
       VALUES (?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE activo=VALUES(activo), entrada=VALUES(entrada), salida=VALUES(salida)`,
      [empId, dia, h.activo ? 1 : 0, h.entrada || null, h.salida || null]
    );
  }
}

// POST /api/empleados/:id/baja
app.post('/api/empleados/:id/baja', auth, adminOnly, async (req, res) => {
  try {
    const { fecha } = req.body;
    await pool.query('UPDATE empleados SET activo=0, fbaja=? WHERE id=?', [fecha, req.params.id]);
    res.json({ ok: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// POST /api/empleados/aumento  (aumento masivo)
app.post('/api/empleados/aumento', auth, adminOnly, async (req, res) => {
  try {
    const { ids, tipo, valor, fecha } = req.body;
    // ids: array de IDs, tipo: 'pct'|'fijo', valor: número, fecha: 'YYYY-MM-DD'
    const [emps] = await pool.query('SELECT id, sueldo FROM empleados WHERE id IN (?)', [ids]);

    for (const e of emps) {
      const sueldoAnterior = parseFloat(e.sueldo);
      const sueldoNuevo = tipo === 'pct'
        ? Math.round(sueldoAnterior * (1 + valor / 100))
        : sueldoAnterior + Math.round(valor);
      const motivo = tipo === 'pct' ? `Aumento ${valor}%` : `Aumento fijo $${Math.round(valor).toLocaleString('es-AR')}`;

      await pool.query('UPDATE empleados SET sueldo=? WHERE id=?', [sueldoNuevo, e.id]);
      await pool.query(
        'INSERT INTO historial_sueldos (empleado_id, fecha, sueldo_anterior, sueldo_nuevo, motivo) VALUES (?,?,?,?,?)',
        [e.id, fecha, sueldoAnterior, sueldoNuevo, motivo]
      );
    }
    res.json({ ok: true, actualizados: emps.length });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ------------------------------------------------------------
// RUTAS — LIQUIDACIONES
// ------------------------------------------------------------

// GET /api/liquidaciones
app.get('/api/liquidaciones', auth, async (req, res) => {
  try {
    const [rows] = await pool.query(
      'SELECT id, periodo, fecha_guardado, lista_sueldo, lista_arca, resultados FROM liquidaciones ORDER BY fecha_guardado DESC'
    );
    res.json(rows.map(r => ({
      ...r,
      resultados:   JSON.parse(r.resultados   || '[]'),
      listaSueldo:  JSON.parse(r.lista_sueldo || '[]'),
      listaArca:    JSON.parse(r.lista_arca   || '[]'),
    })));
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// POST /api/liquidaciones
app.post('/api/liquidaciones', auth, adminOnly, async (req, res) => {
  try {
    const { periodo, resultados, listaSueldo, listaArca } = req.body;
    const [r] = await pool.query(
      'INSERT INTO liquidaciones (periodo, resultados, lista_sueldo, lista_arca) VALUES (?,?,?,?)',
      [periodo, JSON.stringify(resultados), JSON.stringify(listaSueldo||[]), JSON.stringify(listaArca||[])]
    );
    res.json({ id: r.insertId });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// DELETE /api/liquidaciones/:id
app.delete('/api/liquidaciones/:id', auth, adminOnly, async (req, res) => {
  try {
    await pool.query('DELETE FROM liquidaciones WHERE id=?', [req.params.id]);
    res.json({ ok: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ------------------------------------------------------------
// HEALTH CHECK
// ------------------------------------------------------------
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

// ------------------------------------------------------------
// ARRANCAR SERVIDOR
// ------------------------------------------------------------
app.listen(PORT, () => {
  console.log(`🚀 VIMA Backend corriendo en puerto ${PORT}`);
});
