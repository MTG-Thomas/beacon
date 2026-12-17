-- Executed by the official image only when PGDATA is empty.
-- Keep the bootstrap superuser separate from Beacon's database owner.
\getenv app_password BEACON_DB_PASSWORD
CREATE ROLE beacon LOGIN PASSWORD :'app_password';
CREATE DATABASE beacon OWNER beacon;
