import { Router } from 'express';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import { pool } from '../db.js';

const router = Router();

const registerKeySchema = z.object({
  serverId: z.string().min(2).max(64),
  // Base64-encoded 32-byte Curve25519 public key (44 chars ending with '=')
  publicKey: z.string().regex(/^[A-Za-z0-9+/]{42,43}=$/),
  deviceLabel: z.string().min(1).max(64),
});

function requireAuth(req: any, res: any, next: any) {
  const header = req.headers.authorization;
  if (!header?.startsWith('Bearer ')) return res.status(401).json({ error: 'Unauthorized' });
  try {
    req.auth = jwt.verify(header.slice(7), process.env.JWT_SECRET!);
    return next();
  } catch {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

router.post('/register', requireAuth, async (req: any, res) => {
  const parsed = registerKeySchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Invalid WireGuard public key payload' });

  const { serverId, publicKey, deviceLabel } = parsed.data;
  const userId = req.auth.sub as string;
  const plan = req.auth.plan as 'free' | 'pro';

  const srvRes = await pool.query('SELECT * FROM servers WHERE id = $1 AND is_active = true', [serverId]);
  if (srvRes.rowCount === 0) return res.status(404).json({ error: 'Server not found' });
  const srv = srvRes.rows[0];

  if (srv.is_pro_only && plan !== 'pro') {
    return res.status(403).json({ error: 'Pro plan required for this server location' });
  }

  // Allocate next unused IPv4 inside the server /24 subnet (e.g., 10.8.0.2 - 10.8.0.254)
  const usedRes = await pool.query('SELECT assigned_ipv4::text FROM device_keys WHERE server_id = $1', [serverId]);
  const usedSet = new Set(usedRes.rows.map((r: any) => r.assigned_ipv4.split('/')[0]));
  const prefixBase = srv.subnet_v4.split('/')[0].split('.').slice(0, 3).join('.');
  let allocatedIp: string | null = null;
  for (let i = 2; i <= 254; i++) {
    const candidate = `${prefixBase}.${i}`;
    if (!usedSet.has(candidate)) {
      allocatedIp = candidate;
      break;
    }
  }
  if (!allocatedIp) return res.status(507).json({ error: 'Server subnet exhausted' });

  await pool.query(
    `INSERT INTO device_keys (user_id, server_id, device_label, public_key, assigned_ipv4)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (public_key) DO UPDATE SET server_id = EXCLUDED.server_id, assigned_ipv4 = EXCLUDED.assigned_ipv4`,
    [userId, serverId, deviceLabel, publicKey, allocatedIp]
  );

  // Push peer dynamically to Ubuntu WireGuard node peer-agent over internal mTLS/HTTPS
  const agentResp = await fetch(`${srv.peer_agent_url}/peers`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Agent-Secret': process.env.PEER_AGENT_SHARED_SECRET!,
    },
    body: JSON.stringify({ publicKey, allowedIp: `${allocatedIp}/32` }),
  });

  if (!agentResp.ok) {
    return res.status(502).json({ error: 'Failed to provision peer on WireGuard server' });
  }

  return res.json({
    clientAddressV4: `${allocatedIp}/32`,
    clientAddressV6: null,
    dnsServers: srv.dns_servers,
    serverPublicKey: srv.public_key,
    endpointHost: srv.endpoint_host,
    endpointPort: srv.endpoint_port,
  });
});

export default router;
