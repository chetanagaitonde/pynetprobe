"""
database.py — SQLite logging for PyNetProbe
All captured packets and anomalies are stored here for report generation.
"""

import sqlite3
import os
from datetime import datetime

DB_PATH = "pynetprobe_sessions.db"


def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS packets (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT,
            src_ip      TEXT,
            dst_ip      TEXT,
            src_port    INTEGER,
            dst_port    INTEGER,
            protocol    TEXT,
            length      INTEGER,
            flags       TEXT,
            info        TEXT
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS anomalies (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT,
            type        TEXT,
            src_ip      TEXT,
            dst_ip      TEXT,
            detail      TEXT,
            severity    TEXT
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS dns_queries (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT,
            src_ip      TEXT,
            query       TEXT,
            query_type  TEXT
        )
    """)

    conn.commit()
    conn.close()


def log_packet(src_ip, dst_ip, src_port, dst_port, protocol, length, flags="", info=""):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        INSERT INTO packets (timestamp, src_ip, dst_ip, src_port, dst_port, protocol, length, flags, info)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (datetime.now().isoformat(), src_ip, dst_ip, src_port, dst_port, protocol, length, flags, info))
    conn.commit()
    conn.close()


def log_anomaly(anom_type, src_ip, dst_ip, detail, severity="MEDIUM"):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        INSERT INTO anomalies (timestamp, type, src_ip, dst_ip, detail, severity)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (datetime.now().isoformat(), anom_type, src_ip, dst_ip, detail, severity))
    conn.commit()
    conn.close()


def log_dns(src_ip, query, query_type):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        INSERT INTO dns_queries (timestamp, src_ip, query, query_type)
        VALUES (?, ?, ?, ?)
    """, (datetime.now().isoformat(), src_ip, query, query_type))
    conn.commit()
    conn.close()


def get_summary():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.execute("SELECT COUNT(*) FROM packets")
    total_packets = c.fetchone()[0]

    c.execute("SELECT protocol, COUNT(*) as cnt FROM packets GROUP BY protocol ORDER BY cnt DESC")
    protocol_counts = c.fetchall()

    c.execute("SELECT src_ip, COUNT(*) as cnt FROM packets GROUP BY src_ip ORDER BY cnt DESC LIMIT 10")
    top_talkers = c.fetchall()

    c.execute("SELECT * FROM anomalies ORDER BY timestamp DESC")
    anomalies = c.fetchall()

    c.execute("SELECT query, COUNT(*) as cnt FROM dns_queries GROUP BY query ORDER BY cnt DESC LIMIT 20")
    dns_queries = c.fetchall()

    c.execute("SELECT dst_port, COUNT(*) as cnt FROM packets WHERE dst_port IS NOT NULL GROUP BY dst_port ORDER BY cnt DESC LIMIT 15")
    top_ports = c.fetchall()

    conn.close()
    return {
        "total_packets": total_packets,
        "protocol_counts": protocol_counts,
        "top_talkers": top_talkers,
        "anomalies": anomalies,
        "dns_queries": dns_queries,
        "top_ports": top_ports,
    }