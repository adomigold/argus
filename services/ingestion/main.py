import asyncio
import hashlib
import json
import logging
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Optional
from uuid import uuid4, UUID

import httpx
from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from aiokafka import AIOKafkaProducer
from redis.asyncio import Redis
import structlog

from .connectors.web_crawler import WebCrawlerConnector
from .connectors.dns_whois import DNSWhoisConnector
from .connectors.news_feed import NewsFeedConnector
from .connectors.social_media import SocialMediaConnector
from .processors.normalizer import DataNormalizer
from .processors.ner_extractor import NERExtractor
from .processors.language_detector import LanguageDetector
from .config import settings
from .dependecies import get_redis, get_kafka_producer, verify_internal_token

log = structlog.get_logger(__name__)
