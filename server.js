require('dotenv').config();
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const { Pool } = require('pg');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(path.join(__dirname)));
app.use(
  session({
    secret: process.env.SESSION_SECRET || 'pet-cafe-dev-secret',
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      maxAge: 1000 * 60 * 60 * 24 * 7, // 7 天
    },
  })
);

// 連接 Neon PostgreSQL（連線字串從 .env 讀取，不寫死在程式裡）
const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: { rejectUnauthorized: false },
    })
  : null;

async function initDatabase() {
  if (!pool) {
    console.warn('⚠️ 尚未設定 DATABASE_URL，請在 .env 檔案中填入你的 Neon 連線網址。');
    return;
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS pets (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      species TEXT NOT NULL,
      size TEXT NOT NULL,
      notes TEXT DEFAULT '',
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  console.log('✅ Neon 資料庫連線與資料表檢查完成');
}

function requireDb(req, res, next) {
  if (!pool) {
    return res.status(503).json({
      error: '尚未設定 Neon 資料庫連線，請先在 .env 填入 DATABASE_URL 並重啟伺服器。',
    });
  }
  next();
}

function requireAuth(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({ error: '請先登入會員' });
  }
  next();
}

// 註冊
app.post('/api/register', requireDb, async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password || password.length < 4) {
    return res.status(400).json({ error: '請輸入 Email，且密碼至少需要 4 個字元' });
  }

  try {
    const passwordHash = await bcrypt.hash(password, 10);
    const result = await pool.query(
      'INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, email',
      [email.trim().toLowerCase(), passwordHash]
    );
    const user = result.rows[0];
    req.session.userId = user.id;
    req.session.userEmail = user.email;
    res.status(201).json({ user });
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).json({ error: '這個 Email 已經註冊過了，請直接登入' });
    }
    console.error(err);
    res.status(500).json({ error: '註冊失敗，請稍後再試' });
  }
});

// 登入
app.post('/api/login', requireDb, async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ error: '請輸入 Email 與密碼' });
  }

  try {
    const result = await pool.query(
      'SELECT id, email, password_hash FROM users WHERE email = $1',
      [email.trim().toLowerCase()]
    );
    const user = result.rows[0];
    if (!user) {
      return res.status(401).json({ error: '帳號或密碼錯誤' });
    }

    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) {
      return res.status(401).json({ error: '帳號或密碼錯誤' });
    }

    req.session.userId = user.id;
    req.session.userEmail = user.email;
    res.json({ user: { id: user.id, email: user.email } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: '登入失敗，請稍後再試' });
  }
});

// 登出
app.post('/api/logout', (req, res) => {
  req.session.destroy(() => {
    res.json({ ok: true });
  });
});

// 取得目前登入狀態
app.get('/api/me', (req, res) => {
  if (!req.session.userId) {
    return res.json({ user: null });
  }
  res.json({
    user: {
      id: req.session.userId,
      email: req.session.userEmail,
    },
  });
});

// 取得「我的毛孩」（只會撈目前登入帳號的資料）
app.get('/api/pets', requireDb, requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT id, name, species, size, notes, created_at FROM pets WHERE user_id = $1 ORDER BY id DESC',
      [req.session.userId]
    );
    res.json({ pets: result.rows });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: '讀取毛孩資料失敗' });
  }
});

// 新增毛孩
app.post('/api/pets', requireDb, requireAuth, async (req, res) => {
  const { name, species, size, notes } = req.body;
  if (!name || !species || !size) {
    return res.status(400).json({ error: '請填寫毛孩的名字、種類與體型' });
  }

  try {
    const result = await pool.query(
      'INSERT INTO pets (user_id, name, species, size, notes) VALUES ($1, $2, $3, $4, $5) RETURNING id, name, species, size, notes, created_at',
      [req.session.userId, name.trim(), species, size, (notes || '').trim()]
    );
    res.status(201).json({ pet: result.rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: '新增毛孩失敗' });
  }
});

// 刪除毛孩（只能刪自己的）
app.delete('/api/pets/:id', requireDb, requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      'DELETE FROM pets WHERE id = $1 AND user_id = $2 RETURNING id',
      [req.params.id, req.session.userId]
    );
    if (result.rowCount === 0) {
      return res.status(404).json({ error: '找不到這筆毛孩資料，或沒有權限刪除' });
    }
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: '刪除毛孩失敗' });
  }
});

initDatabase()
  .catch((err) => {
    console.error('❌ 初始化資料庫失敗：', err.message);
  })
  .finally(() => {
    app.listen(PORT, () => {
      console.log(`🚀 毛小孩咖啡店伺服器已啟動：http://localhost:${PORT}`);
    });
  });
