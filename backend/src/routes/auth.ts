import { Router } from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import { pool } from '../db.js';

const router = Router();
const authSchema = z.object({
  email: z.string().email().max(255),
  password: z.string().min(10).max(128),
});

router.post('/register', async (req, res) => {
  const parsed = authSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Invalid credentials format' });

  const { email, password } = parsed.data;
  const hash = await bcrypt.hash(password, 12);

  try {
    const result = await pool.query(
      'INSERT INTO users (email, password_hash, plan, max_devices) VALUES ($1, $2, $3, $4) RETURNING id, email, plan',
      [email.toLowerCase(), hash, 'free', 1]
    );
    const user = result.rows[0];
    const token = jwt.sign(
      { sub: user.id, plan: user.plan },
      process.env.JWT_SECRET!,
      { expiresIn: '24h' }
    );
    return res.status(201).json({ accessToken: token, email: user.email, plan: user.plan });
  } catch (err: any) {
    if (err?.code === '23505') return res.status(409).json({ error: 'Account already exists' });
    return res.status(500).json({ error: 'Registration failed' });
  }
});

router.post('/login', async (req, res) => {
  const parsed = authSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Invalid login payload' });

  const { email, password } = parsed.data;
  const result = await pool.query(
    'SELECT id, email, password_hash, plan FROM users WHERE email = $1',
    [email.toLowerCase()]
  );

  if (result.rowCount === 0) return res.status(401).json({ error: 'Invalid email or password' });

  const user = result.rows[0];
  const ok = await bcrypt.compare(password, user.password_hash);
  if (!ok) return res.status(401).json({ error: 'Invalid email or password' });

  const token = jwt.sign(
    { sub: user.id, plan: user.plan },
    process.env.JWT_SECRET!,
    { expiresIn: '24h' }
  );

  return res.json({ accessToken: token, email: user.email, plan: user.plan });
});

export default router;
