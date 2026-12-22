import fs from 'node:fs';
import https from 'node:https';
import express from 'express';
import helmet from 'helmet';
import dotenv from 'dotenv';
import authRoutes from './routes/auth.js';
import serverRoutes from './routes/servers.js';
import keyRoutes from './routes/keys.js';

dotenv.config();

const app = express();

// Harden HTTP headers; NEVER attach morgan or access-log middleware that logs client IPs.
app.use(helmet());
app.use(express.json({ limit: '64kb' }));
app.disable('x-powered-by');

app.use('/api/auth', authRoutes);
app.use('/api/servers', serverRoutes);
app.use('/api/keys', keyRoutes);

app.get('/health', (_req, res) => {
  res.json({ status: 'ok' });
});

const port = Number(process.env.PORT ?? 8443);
const certPath = process.env.TLS_CERT_PATH;
const keyPath = process.env.TLS_KEY_PATH;

if (certPath && keyPath && fs.existsSync(certPath) && fs.existsSync(keyPath)) {
  const credentials = {
    cert: fs.readFileSync(certPath),
    key: fs.readFileSync(keyPath),
  };
  https.createServer(credentials, app).listen(port, '0.0.0.0', () => {
    console.log(`Nafaq VPN HTTPS API listening on port ${port}`);
  });
} else {
  // Behind a TLS-terminating reverse proxy (Caddy / Nginx) ONLY on loopback
  app.listen(port, '127.0.0.1', () => {
    console.log(`Nafaq VPN API listening on loopback port ${port} (TLS must terminate at proxy)`);
  });
}
