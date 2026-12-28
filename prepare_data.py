"""Step 1: turn the raw login file (31 million rows) into one row per IP address per day.

Usage:  python prepare_data.py path/to/rba-dataset.csv
Output: ip_day.csv.gz  (only IP-days with at least 5 failed logins)
"""
import sys
import numpy as np
import pandas as pd

RAW_FILE = sys.argv[1] if len(sys.argv) > 1 else "rba-dataset.csv"
MIN_FAILED = 5            # an IP needs 5 failed logins in a day before we judge it
# One single "user" holds 14 million rows and almost all of them failed.
# We treat it as the placeholder for "this username does not exist".
UNKNOWN_USER = -4324475583306591935

COLUMNS = ["Login Timestamp", "User ID", "IP Address", "Country", "ASN",
           "User Agent String", "Device Type", "Login Successful", "Is Attack IP"]

# --- 1. Read the 9 GB file in pieces and keep small data types ---------------
parts = []
for chunk in pd.read_csv(RAW_FILE, usecols=COLUMNS, chunksize=1_000_000):
    time = pd.to_datetime(chunk["Login Timestamp"], format="mixed")
    ip = chunk["IP Address"].str.split(".", expand=True).astype("int64")
    parts.append(pd.DataFrame({
        "second": (time - pd.Timestamp("2020-01-01")).dt.total_seconds().astype("int32"),
        # the IP address as one number: 1.2.3.4 -> 1*256^3 + 2*256^2 + 3*256 + 4
        "ip": (ip[0] * 256**3 + ip[1] * 256**2 + ip[2] * 256 + ip[3]).astype("uint32"),
        "user": chunk["User ID"].astype("int64"),
        "agent": pd.util.hash_array(chunk["User Agent String"].fillna("").to_numpy(dtype=object)),
        "asn": chunk["ASN"].astype("int32"),
        "country": chunk["Country"].fillna("none").astype(str),
        "mobile": (chunk["Device Type"] == "mobile").astype("int8"),
        "bot": (chunk["Device Type"] == "bot").astype("int8"),
        "failed": (~chunk["Login Successful"].astype(bool)).astype("int8"),
        "attack": chunk["Is Attack IP"].astype("int8"),
    }))
    parts[-1]["country"] = parts[-1]["country"].astype("category")
countries = pd.api.types.union_categoricals([p["country"] for p in parts]).categories
for p in parts:
    p["country"] = p["country"].cat.set_categories(countries)
df = pd.concat(parts, ignore_index=True)
del parts
print("Raw logins:", len(df), "| attack share:", round(df["attack"].mean(), 4))
print("Logins on the placeholder user:", (df["user"] == UNKNOWN_USER).sum())

# --- 2. Keep only the IP-days with enough failed logins ----------------------
df["day"] = (df["second"] // 86400).astype("int16")
failed_that_day = df.groupby(["ip", "day"])["failed"].transform("sum")
df = df[failed_that_day >= MIN_FAILED].sort_values(["ip", "day", "second"], kind="stable")
print("Logins inside the kept IP-days:", len(df))

# --- 3. Helper columns -------------------------------------------------------
df["unknown"] = (df["user"] == UNKNOWN_USER).astype("int8")
df["known_user"] = df["user"].where(df["unknown"] == 0)       # empty for unknown names
df["hour"] = (df["second"] % 86400) // 3600
df["night"] = (df["hour"] < 6).astype("int8")
df["gap"] = df.groupby(["ip", "day"])["second"].diff()        # seconds since last try

# --- 4. One row per IP per day -----------------------------------------------
table = df.groupby(["ip", "day"]).agg(
    attempts=("failed", "size"),
    failed=("failed", "sum"),
    unknown_share=("unknown", "mean"),       # guesses on names that do not exist
    known_users=("known_user", "nunique"),   # how many real accounts were tried
    agents=("agent", "nunique"),             # how many different browsers/tools
    mobile_share=("mobile", "mean"),
    bot_share=("bot", "mean"),
    night_share=("night", "mean"),
    active_hours=("hour", "nunique"),
    median_gap=("gap", "median"),            # small = fast, automatic guessing
    gap_std=("gap", "std"),                  # small = regular, like a script
    asn=("asn", "first"),
    country=("country", "first"),
    attack=("attack", "max"),                # LABEL: IP is on a known attacker list
).reset_index()
table["fail_rate"] = table["failed"] / table["attempts"]
table["date"] = pd.Timestamp("2020-01-01") + pd.to_timedelta(table["day"], unit="D")
table = table.drop(columns="day").sort_values(["date", "ip"])
table.to_csv("ip_day.csv.gz", index=False, float_format="%.5g")
print("Saved ip_day.csv.gz with", len(table), "rows | attack share:", round(table["attack"].mean(), 4))
