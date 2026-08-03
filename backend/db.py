"""
PhishGuard AI — Async MongoDB Interface
Manages connection, indexes, feedback storage, spam control, and threat confirmation.
"""

import os
import logging
import asyncio
from datetime import datetime, timedelta
import tldextract
from motor.motor_asyncio import AsyncIOMotorClient

logger = logging.getLogger("phishguard")

MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
client = None
db = None


def get_db():
    """Get the active database connection instance."""
    global client, db
    if db is None:
        client = AsyncIOMotorClient(MONGO_URI)
        db = client["phishguard"]
    return db


async def init_db():
    """Initialize collections and unique indices on startup."""
    try:
        database = get_db()
        # Set up a unique index on the 'domain' field in flagged_domains
        await database["flagged_domains"].create_index("domain", unique=True)
        
        # PERF-1: Create indexes on 'scans' collection for query speedup
        await database["scans"].create_index([("timestamp", -1)])
        await database["scans"].create_index([("risk_level", 1), ("timestamp", -1)])
        
        # PERF-2: TTL index on scans (expire after 90 days)
        await database["scans"].create_index("timestamp", expireAfterSeconds=90 * 24 * 3600)
        
        # PERF-1: Compound index on feedback for duplicate check
        await database["feedback"].create_index([("url", 1), ("correct_label", 1), ("timestamp", -1)])
        
        # PERF-1: Index on trusted_domains domain lookups
        await database["trusted_domains"].create_index("domain", unique=True)
        
        logger.info("MongoDB initialized successfully with unique indices and TTL rules")
    except Exception as e:
        logger.error("Failed to initialize MongoDB: %s", e)


def get_registered_domain(url: str) -> str:
    """Extract registered domain (e.g. paypal.com from secure.paypal.com/login)."""
    try:
        ext = tldextract.extract(url)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}".lower()
        return url.lower()
    except Exception:
        return url.lower()


async def add_feedback(url: str, predicted_label: str, correct_label: str, user_feedback: str) -> bool:
    """
    Log user feedback with spam checking.
    If the submission represents a false negative (reported as phishing but predicted safe)
    or user disagrees, increment reports on flagged_domains.
    """
    try:
        database = get_db()
        domain = get_registered_domain(url)

        # Spam protection: Check if same URL was reported in the last 24 hours
        time_limit = datetime.utcnow() - timedelta(hours=24)
        duplicate = await database["feedback"].find_one({
            "url": url,
            "correct_label": correct_label,
            "timestamp": {"$gte": time_limit}
        })

        if duplicate:
            logger.info("Spam prevention: Duplicate feedback ignored for URL %s", url)
            return False

        # Insert new feedback record
        feedback_doc = {
            "url": url,
            "domain": domain,
            "predicted_label": predicted_label,
            "correct_label": correct_label,
            "user_feedback": user_feedback,
            "timestamp": datetime.utcnow(),
            "processed": False
        }
        await database["feedback"].insert_one(feedback_doc)
        logger.info("Feedback stored for URL: %s", url)

        # If reported as phishing (user says "wrong" to safe, or labels phishing), increment threat list
        if correct_label == "phishing":
            # SEC-3: Use atomic $inc to prevent race conditions in concurrent feedback.
            # Previous code used a read-modify-write pattern that lost increments
            # when multiple requests arrived simultaneously.
            from pymongo import ReturnDocument
            CONFIRMATION_THRESHOLD = 5  # Require 5 unique reports before auto-confirming

            updated = await database["flagged_domains"].find_one_and_update(
                {"domain": domain},
                {
                    "$inc": {"times_reported": 1},
                    "$set": {
                        "last_seen": datetime.utcnow(),
                    },
                    "$setOnInsert": {
                        "domain": domain,
                        "risk_score": 100,
                        "first_seen": datetime.utcnow(),
                        "confirmed": False,
                        "source": "user_feedback"
                    }
                },
                upsert=True,
                return_document=ReturnDocument.AFTER
            )

            # Check if threshold is reached and update confirmed status atomically
            if updated and updated.get("times_reported", 0) >= CONFIRMATION_THRESHOLD and not updated.get("confirmed"):
                await database["flagged_domains"].update_one(
                    {"domain": domain},
                    {"$set": {"confirmed": True, "risk_score": 100}}
                )
                logger.info("Domain %s auto-confirmed as threat (reports: %d)", domain, updated["times_reported"])
            else:
                logger.info("Incremented reports for %s. Times reported: %d, Confirmed: %s",
                            domain, updated.get("times_reported", 0), updated.get("confirmed", False))

        return True

    except Exception as e:
        logger.error("Database error in add_feedback: %s", e)
        return False


async def is_domain_flagged(domain: str) -> bool:
    """Check if a registered domain is confirmed as a phishing threat by community reports."""
    try:
        database = get_db()
        record = await database["flagged_domains"].find_one({
            "domain": domain.lower(),
            "confirmed": True
        })
        return record is not None
    except Exception as e:
        logger.error("Database error in is_domain_flagged: %s", e)
        return False


async def get_db_stats() -> dict:
    """Collect system counts for reporting dashboard."""
    try:
        database = get_db()
        total_feedback = await database["feedback"].count_documents({})
        confirmed_threats = await database["flagged_domains"].count_documents({"confirmed": True})
        
        # Pending review are watch-list items reported 1 or 2 times but not yet confirmed
        pending_review = await database["flagged_domains"].count_documents({"confirmed": False})

        return {
            "total_feedback": total_feedback,
            "confirmed_threats": confirmed_threats,
            "pending_review": pending_review
        }
    except Exception as e:
        logger.error("Database error in get_db_stats: %s", e)
        return {
            "total_feedback": 0,
            "confirmed_threats": 0,
            "pending_review": 0
        }


async def log_scan(url: str, risk_score: int, risk_level: str, prediction: str):
    """Log a scan attempt to MongoDB scans collection."""
    try:
        database = get_db()
        domain = get_registered_domain(url)
        scan_doc = {
            "url": url,
            "domain": domain,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "prediction": prediction,
            "timestamp": datetime.utcnow()
        }
        await database["scans"].insert_one(scan_doc)
        logger.info("Scan logged for URL: %s", url)
    except Exception as e:
        logger.error("Database error in log_scan: %s", e)


async def get_recent_scans(limit: int = 10) -> list:
    """Retrieve the most recent scanned URLs."""
    try:
        database = get_db()
        cursor = database["scans"].find({}, {"_id": 0}).sort("timestamp", -1).limit(limit)
        return await cursor.to_list(length=limit)
    except Exception as e:
        logger.error("Database error in get_recent_scans: %s", e)
        return []


async def get_admin_stats() -> dict:
    """Generate full statistical aggregates for admin dashboard overview."""
    try:
        database = get_db()
        total_scans = await database["scans"].count_documents({})
        threats_caught = await database["scans"].count_documents({"risk_level": "dangerous"})
        feedback_received = await database["feedback"].count_documents({})
        flagged_domains = await database["flagged_domains"].count_documents({})
        
        # Generate 7-day overview (threats vs safe)
        tasks = []
        days_info = []
        for i in range(6, -1, -1):
            day_start = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=i)
            day_end = day_start + timedelta(days=1)
            days_info.append(day_start)
            
            # PERF-3: Query count tasks (run in parallel using asyncio.gather)
            t_task = database["scans"].count_documents({
                "risk_level": "dangerous",
                "timestamp": {"$gte": day_start, "$lt": day_end}
            })
            s_task = database["scans"].count_documents({
                "risk_level": {"$ne": "dangerous"},
                "timestamp": {"$gte": day_start, "$lt": day_end}
            })
            tasks.append(t_task)
            tasks.append(s_task)
            
        results = await asyncio.gather(*tasks)
        
        threats_over_time = []
        for idx, day_start in enumerate(days_info):
            threats_count = results[idx * 2]
            safe_count = results[idx * 2 + 1]
            date_str = day_start.strftime("%Y-%m-%d")
            threats_over_time.append({
                "date": date_str,
                "threats": threats_count,
                "safe": safe_count
            })
        
        return {
            "total_scans": total_scans,
            "threats_caught": threats_caught,
            "feedback_received": feedback_received,
            "flagged_domains": flagged_domains,
            "threats_over_time": threats_over_time
        }
    except Exception as e:
        logger.error("Database error in get_admin_stats: %s", e)
        return {
            "total_scans": 0,
            "threats_caught": 0,
            "feedback_received": 0,
            "flagged_domains": 0,
            "threats_over_time": []
        }


async def manually_flag_domain(domain: str, risk_score: int, source: str) -> bool:
    """Manually flag a domain as a confirmed phishing threat."""
    try:
        domain = domain.strip().lower()
        if domain.startswith("www."):
            domain = domain[4:]
        
        database = get_db()
        # Remove from trusted_domains if present
        await database["trusted_domains"].delete_one({"domain": domain})
        
        await database["flagged_domains"].update_one(
            {"domain": domain},
            {
                "$set": {
                    "domain": domain,
                    "risk_score": risk_score,
                    "confirmed": True,
                    "source": source,
                    "times_reported": 1,
                    "last_seen": datetime.utcnow()
                },
                "$setOnInsert": {
                    # LOGIC-3: Keep original first_seen on upsert
                    "first_seen": datetime.utcnow()
                }
            },
            upsert=True
        )
        return True
    except Exception as e:
        logger.error("Database error in manually_flag_domain: %s", e)
        return False


async def manually_trust_domain(domain: str, added_by: str) -> bool:
    """Manually trust/whitelist a domain."""
    try:
        domain = domain.strip().lower()
        if domain.startswith("www."):
            domain = domain[4:]
            
        database = get_db()
        # Remove from flagged_domains if present
        await database["flagged_domains"].delete_one({"domain": domain})
        
        await database["trusted_domains"].update_one(
            {"domain": domain},
            {"$set": {
                "domain": domain,
                "added_by": added_by,
                "timestamp": datetime.utcnow()
            }},
            upsert=True
        )
        return True
    except Exception as e:
        logger.error("Database error in manually_trust_domain: %s", e)
        return False


async def is_domain_trusted(url: str) -> bool:
    """Check if a URL belongs to a manually whitelisted trusted domain."""
    try:
        from urllib.parse import urlparse
        hostname = urlparse(url).hostname or ""
        hostname = hostname.lower()
        # Remove "www." prefix if it exists to normalize search
        if hostname.startswith("www."):
            hostname = hostname[4:]
        
        database = get_db()
        record = await database["trusted_domains"].find_one({
            "domain": hostname
        })
        return record is not None
    except Exception as e:
        logger.error("Database error in is_domain_trusted: %s", e)
        return False

