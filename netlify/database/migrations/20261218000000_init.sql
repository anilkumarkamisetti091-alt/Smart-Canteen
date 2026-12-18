CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY,
  email TEXT UNIQUE,
  pw TEXT NOT NULL,
  role TEXT NOT NULL,
  canteen INTEGER,
  verified INTEGER NOT NULL DEFAULT 0,
  otp TEXT,
  otp_exp DOUBLE PRECISION,
  tries INTEGER NOT NULL DEFAULT 0,
  phone TEXT,
  college_name TEXT NOT NULL DEFAULT '',
  college_key TEXT NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_phone
  ON users(phone)
  WHERE phone IS NOT NULL;

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  "user" INTEGER NOT NULL,
  exp DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS canteens (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  location TEXT NOT NULL DEFAULT 'Campus',
  hours TEXT NOT NULL DEFAULT '08:00-18:00',
  college_name TEXT NOT NULL DEFAULT '',
  college_key TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS food_items (
  id SERIAL PRIMARY KEY,
  canteen INTEGER NOT NULL,
  name TEXT NOT NULL,
  price INTEGER NOT NULL,
  available INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS pickup_slots (
  id SERIAL PRIMARY KEY,
  canteen INTEGER NOT NULL,
  time TEXT NOT NULL,
  max_orders INTEGER NOT NULL DEFAULT 15
);

CREATE TABLE IF NOT EXISTS orders (
  id SERIAL PRIMARY KEY,
  "user" INTEGER NOT NULL,
  canteen INTEGER NOT NULL,
  slot INTEGER NOT NULL,
  pickup DOUBLE PRECISION NOT NULL,
  items TEXT NOT NULL,
  total INTEGER NOT NULL,
  status TEXT NOT NULL,
  paid INTEGER NOT NULL DEFAULT 0,
  payment_mode TEXT NOT NULL DEFAULT 'cash',
  payment_ref TEXT NOT NULL DEFAULT '',
  college_key TEXT NOT NULL DEFAULT '',
  code TEXT NOT NULL,
  exp DOUBLE PRECISION NOT NULL,
  created DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS order_items (
  order_id INTEGER NOT NULL,
  food INTEGER NOT NULL,
  qty INTEGER NOT NULL,
  price INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS security_events (
  id SERIAL PRIMARY KEY,
  "user" INTEGER,
  kind TEXT NOT NULL,
  at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS payment_intents (
  id SERIAL PRIMARY KEY,
  "user" INTEGER NOT NULL,
  gateway_order_id TEXT UNIQUE NOT NULL,
  canteen INTEGER NOT NULL,
  slot INTEGER NOT NULL,
  pickup DOUBLE PRECISION NOT NULL,
  items TEXT NOT NULL,
  total INTEGER NOT NULL,
  expires DOUBLE PRECISION NOT NULL,
  status TEXT NOT NULL,
  result TEXT
);

CREATE TABLE IF NOT EXISTS payment_modes (
  college_key TEXT NOT NULL,
  code TEXT NOT NULL,
  label TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (college_key, code)
);

CREATE TABLE IF NOT EXISTS payment_account (
  college_key TEXT PRIMARY KEY,
  holder_name TEXT NOT NULL DEFAULT '',
  upi_id TEXT NOT NULL DEFAULT '',
  bank_name TEXT NOT NULL DEFAULT '',
  account_number TEXT NOT NULL DEFAULT '',
  ifsc TEXT NOT NULL DEFAULT '',
  scanner_mime TEXT NOT NULL DEFAULT '',
  scanner_data TEXT NOT NULL DEFAULT '',
  updated_at DOUBLE PRECISION NOT NULL DEFAULT 0
);

INSERT INTO users (email, pw, role, canteen, verified, college_name, college_key)
VALUES (
  'admin@college.edu',
  'b5f6cc9c18f5d5097f1546fbcb84786e:e14857e39d4b462e11f489b7943f8770afc6e763605e3b9e92e2fc7eb0a65a71b31e1544156fb1a01adf9df609ce33ca34499cebf1c9cf4fc8deb148b92413a5',
  'admin',
  NULL,
  1,
  '',
  ''
)
ON CONFLICT (email) DO NOTHING;
