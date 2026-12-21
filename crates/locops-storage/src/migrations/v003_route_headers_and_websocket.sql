-- Migration 003: Add websocket_support and custom_headers to routes table

ALTER TABLE routes ADD COLUMN websocket_support INTEGER NOT NULL DEFAULT 1;
ALTER TABLE routes ADD COLUMN custom_headers TEXT NOT NULL DEFAULT '[]';
