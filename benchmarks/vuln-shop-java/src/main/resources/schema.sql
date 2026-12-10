CREATE TABLE IF NOT EXISTS users (
    id BIGINT PRIMARY KEY,
    username VARCHAR(64),
    password VARCHAR(128),
    role VARCHAR(32)
);

CREATE TABLE IF NOT EXISTS orders (
    id BIGINT PRIMARY KEY,
    order_no VARCHAR(64),
    customer VARCHAR(64),
    amount DECIMAL(10, 2),
    status VARCHAR(32),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO users (id, username, password, role) VALUES
    (1, 'admin', 'admin123', 'admin'),
    (2, 'alice', 'alice123', 'user');

INSERT INTO orders (id, order_no, customer, amount, status) VALUES
    (1, 'SO-2026-001', 'alice', 199.00, 'PAID'),
    (2, 'SO-2026-002', 'bob', 299.00, 'PAID');
