-- Nafaq VPN Backend Schema (PostgreSQL 15+)
-- ZERO-LOG DESIGN: Never create tables storing user source IPs, visited hosts, DNS queries, or session history.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TYPE user_plan AS ENUM ('free', 'pro');

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    plan user_plan NOT NULL DEFAULT 'free',
    max_devices INTEGER NOT NULL DEFAULT 2,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE servers (
    id TEXT PRIMARY KEY,
    country_code CHAR(2) NOT NULL,
    country_name_ar TEXT NOT NULL,
    country_name_en TEXT NOT NULL,
    city TEXT NOT NULL,
    endpoint_host TEXT NOT NULL,
    endpoint_port INTEGER NOT NULL DEFAULT 51820,
    public_key TEXT NOT NULL,
    subnet_v4 CIDR NOT NULL,
    subnet_v6 CIDR,
    dns_servers TEXT[] NOT NULL DEFAULT ARRAY['10.8.0.1'],
    is_pro_only BOOLEAN NOT NULL DEFAULT false,
    is_active BOOLEAN NOT NULL DEFAULT true,
    load_percent INTEGER NOT NULL DEFAULT 0 CHECK (load_percent BETWEEN 0 AND 100),
    peer_agent_url TEXT NOT NULL
);

CREATE TABLE device_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    device_label TEXT NOT NULL,
    public_key TEXT NOT NULL UNIQUE,
    assigned_ipv4 INET NOT NULL,
    assigned_ipv6 INET,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (server_id, assigned_ipv4)
);

CREATE INDEX idx_device_keys_user ON device_keys(user_id);
CREATE INDEX idx_device_keys_server ON device_keys(server_id);
