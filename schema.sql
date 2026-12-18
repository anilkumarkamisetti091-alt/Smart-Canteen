CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, pw TEXT, role TEXT, canteen INT, verified INT, otp TEXT, otp_exp REAL, tries INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user INT, exp REAL);
CREATE TABLE IF NOT EXISTS canteens(id INTEGER PRIMARY KEY, name TEXT, location TEXT DEFAULT 'Campus', hours TEXT DEFAULT '08:00-18:00');
CREATE TABLE IF NOT EXISTS food_items(id INTEGER PRIMARY KEY, canteen INT, name TEXT, price INT, available INT DEFAULT 1);
CREATE TABLE IF NOT EXISTS pickup_slots(id INTEGER PRIMARY KEY, canteen INT, time TEXT, max_orders INT DEFAULT 15);
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, user INT, canteen INT, slot INT, pickup REAL, items TEXT, total INT, status TEXT, paid INT DEFAULT 0, code TEXT, exp REAL, created REAL);
CREATE TABLE IF NOT EXISTS order_items(order_id INT, food INT, qty INT, price INT);
CREATE TABLE IF NOT EXISTS security_events(id INTEGER PRIMARY KEY, user INT, kind TEXT, at REAL);
CREATE TABLE IF NOT EXISTS payment_intents(id INTEGER PRIMARY KEY, user INT, gateway_order_id TEXT UNIQUE, canteen INT, slot INT, pickup REAL, items TEXT, total INT, expires REAL, status TEXT, result TEXT);
