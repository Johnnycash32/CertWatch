"""
APScheduler-based background worker for periodic SSL monitoring.
"""
import logging
import os
import signal
import sys
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger

from app.services.monitoring import run_monitoring_cycle

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

scheduler = AsyncIOScheduler()


def setup_scheduler():
    """Configure the scheduler with monitoring jobs."""
    # Run monitoring cycle every minute
    scheduler.add_job(
        run_monitoring_cycle,
        IntervalTrigger(minutes=1),
        id="monitoring_cycle",
        name="SSL Certificate Monitoring Cycle",
        replace_existing=True,
        max_instances=1,
        coalesce=True,
    )
    logger.info("Scheduler configured with monitoring job")


async def start_scheduler():
    """Start the scheduler."""
    setup_scheduler()
    scheduler.start()
    logger.info("Scheduler started")


async def shutdown_scheduler():
    """Shutdown the scheduler gracefully."""
    logger.info("Shutting down scheduler...")
    scheduler.shutdown(wait=True)
    logger.info("Scheduler stopped")


def main():
    """Entry point for running the scheduler as a standalone process."""
    import asyncio
    
    async def run():
        await start_scheduler()
        
        # Handle shutdown signals
        loop = asyncio.get_running_loop()
        
        def signal_handler():
            logger.info("Received shutdown signal")
            asyncio.create_task(shutdown_scheduler())
        
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, signal_handler)
        
        # Keep running
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            pass
    
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        logger.info("Scheduler interrupted")


if __name__ == "__main__":
    main()