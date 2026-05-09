"""
Core entity models shared across all ARGUS platform services.
"""
from __future__ import annotations
from datetime import datetime
from enum import Enum
from typing import Any, Optional
from uuid import UUID, uuid4

from pydantic import BaseModel, EmailStr, Field, field_validator


# ------------------------------------------
# ENUMARATIONS
# ------------------------------------------

class EntityType(str, Enum):
    """Enumeration of entity types."""
    PERSON = "person"
    ORGANIZATION = "organization"
    DOMAIN = "domain"
    EMAIL = "email"
    PHONE = "phone"
    IP_ADDRESS = "ip_address"
    LOCATION = "location"
    DOCUMENT = "document"
    ACCOUNT = "account"
    URL = "url"
    HASH = "hash"


class RelationshipType(str, Enum):
    OWNS = "owns"
    WORKS_AT = "works_at"
    MENTIONED_IN = "mentioned_in"
    COMMUNICATES_WITH = "communicates_with"
    HOSTS = "hosts"
    RELATED_TO = "related_to"
    MEMBER_OF = "member_of"
    LOCATED_AT = "located_at"
    REGISTERED_BY = "registered_by"
    RESOLVES_TO = "resolves_to"
    ALIAS_OF = "alias_of"


class SourceType(str, Enum):
    WEB_CRAWL = "web_crawl"
    SOCIAL_MEDIA = "social_media"
    NEWS_FEED = "news_feed"
    DNS_WHOIS = "dns_whois"
    PUBLIC_API = "public_api"
    CORE_REPOSITORY = "core_repository"
    DOCUMENT = "document"
    MANUAL = "manual"
    OSINT_TOOL = "osint_tool"


class RiskLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


class DataClassification(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


# ------------------------------------------
# SOURCE ATTRIBUTION
# ------------------------------------------

class DataSource(BaseModel):
    source_id: UUID = Field(default_factory=uuid4)
    source_type: SourceType
    source_url: Optional[str] = None
    source_name: str
    collected_at: datetime = Field(
        default_factory=datetime.now(datetime.timezone.utc))
    collector_version: str = "1.0.0"
    raw_data_ref: Optional[Any] = None  # S3 key for raw data
    confidence: float = Field(ge=0.0, le=1.0, default=0.8)
    is_verified: bool = False


# ------------------------------------------
# BASE ENTITY
# ------------------------------------------

class BaseEntity(BaseModel):
    entity_id: UUID = Field(default_factory=uuid4)
    entity_type: EntityType
    label: str  # A human-readable name or identifier for the entity
    aliases: list[str] = Field(default_factory=list)
    sources: list[DataSource] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0, default=0.5)
    risk_level: RiskLevel = RiskLevel.UNKNOWN
    risk_score: float = Field(ge=0.0, le=100.0, default=0.0)
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    classification: DataClassification = DataClassification.PUBLIC
    is_suppressed: bool = False  # GDPR opt-out flag
    created_at: datetime = Field(
        default_factory=datetime.now(datetime.timezone.utc))
    updated_at: datetime = Field(
        default_factory=datetime.now(datetime.timezone.utc))
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None

    def merge_with(self, other: BaseEntity) -> BaseEntity:
        """
        Merge another entity's data into this one (identity resolution).
        """
        if other.entity_type != self.entity_type:
            raise ValueError("Can only merge entities of the same types")

        self.aliases = list(set(self.aliases + other.aliases + [other.label]))
        self.sources.extend(other.sources)
        self.tags = list(set(self.tags + other.tags))
        self.confidence = max(self.confidence, other.confidence)
        self.updated_at = datetime.now(datetime.timezone.utc)
        return self


# ------------------------------------------
# ENTITY SUBTYPES
# ------------------------------------------

class PersonEntity(BaseEntity):
    entity_type: EntityType = EntityType.PERSON
    full_name: str
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    emails = list[str] = Field(default_factory=list)
    phones = list[str] = Field(default_factory=list)
    social_accounts: dict[str, str] = Field(
        default_factory=dict)  # platform -> handle
    nationality: Optional[str] = None
    date_of_birth: Optional[str] = None  # Stored as string for privacy reasons
    occupation: Optional[str] = None
    organizations: list[str] = Field(default_factory=list)
    locations: list[str] = Field(default_factory=list)
    bio: Optional[str] = None
    profile_image_url: Optional[str] = None
    is_pep: bool = False  # Politically Exposed Person
    sanctions_hits: list[str] = Field(default_factory=list)


class OrganizationEntity(BaseEntity):
    entity_type: EntityType = EntityType.ORGANIZATION
    name: str
    legal_name: Optional[str] = None
    registration_number: Optional[str] = None
    jurisdiction: Optional[str] = None
    industry: Optional[str] = None
    website: Optional[str] = None
    headquarters: Optional[str] = None
    founded_year: Optional[int] = None
    employee_count: Optional[int] = None
    revenue: Optional[float] = None
    subsidiaries: list[str] = Field(default_factory=list)
    officers: list[str] = Field(default_factory=list)
    is_sanctioned: bool = False
    lei_code: Optional[str] = None  # Legal Entity Identifier


class DomainEntity(BaseEntity):
    entity_type: EntityType = EntityType.DOMAIN
    domain: str
    registrar: Optional[str] = None
    registrant: Optional[str] = None
    registration_date: Optional[datetime] = None
    expiry_date: Optional[datetime] = None
    name_servers: list[str] = Field(default_factory=list)
    ip_addresses: list[str] = Field(default_factory=list)
    mx_records: list[str] = Field(default_factory=list)
    ssl_issuer: Optional[str] = None
    ssl_expiry: Optional[datetime] = None
    technologies: list[str] = Field(default_factory=list)
    subdomains: list[str] = Field(default_factory=list)
    is_parked: bool = False
    is_malicious: bool = False
    abuse_score: float = 0.0


class EmailEntity(BaseEntity):
    entity_type: EntityType = EntityType.EMAIL
    address: str
    domain: Optional[str] = None
    is_valid: bool = True
    is_disposable: bool = False
    is_leaked: bool = False
    breach_count: int = 0
    breach_names: list[str] = Field(default_factory=list)
    smtp_valid: Optional[bool] = None
    deliverability: Optional[str] = None


class IPAddressEntity(BaseEntity):
    entity_type: EntityType = EntityType.IP_ADDRESS
    address: str
    version: int = 4  # 4 or 6
    asn: Optional[int] = None
    asn_org: Optional[str] = None
    country: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    is_tor: bool = False
    is_vpn: bool = False
    is_proxy: bool = False
    is_datacenter: bool = False
    abuse_score: float = 0.0
    open_ports: list[int] = Field(default_factory=list)
    reverse_dns: Optional[str] = None


class AccountEntity(BaseEntity):
    entity_type: EntityType = EntityType.ACCOUNT
    platform: str
    username: str
    display_name: Optional[str] = None
    profile_url: Optional[str] = None
    account_id: Optional[str] = None
    follower_count: Optional[int] = None
    following_count: Optional[int] = None
    post_count: Optional[int] = None
    account_created: Optional[datetime] = None
    is_verified: bool = False
    is_active: bool = True
    bio: Optional[str] = None


class DocumentEntity(BaseEntity):
    entity_type: EntityType = EntityType.DOCUMENT
    title: Optional[str] = None
    url: Optional[str] = None
    file_type: Optional[str] = None
    file_size: Optional[int] = None
    file_hash: Optional[str] = None
    language: Optional[str] = None
    author: Optional[str] = None
    published_date: Optional[datetime] = None
    content_preview: Optional[str] = None
    s3_key: Optional[str] = None  # Reference to raw document in S3
    word_count: Optional[int] = None
    extracted_entities: list[BaseEntity] = Field(default_factory=list)


class LocationEntity(BaseEntity):
    entity_type: EntityType = EntityType.LOCATION
    name: str
    address: Optional[str] = None
    city: Optional[str] = None
    region: Optional[str] = None
    country: Optional[str] = None
    country_code: Optional[str] = None
    postal_code: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    place_type: Optional[str] = None  # e.g. city, state, country, etc.


# ------------------------------------------
# GRAPH EDGE
# ------------------------------------------

class GraphEdge(BaseModel):
    edge_id: UUID = Field(default_factory=uuid4)
    source_entity_id: UUID
    target_entity_id: UUID
    relationship_type: RelationshipType
    confidence: float = Field(ge=0.0, le=1.0, default=0.5)
    weight: float = Field(ge=0.0, le=1.0, default=0.5)
    sources: list[DataSource] = Field(default_factory=list)
    valid_from: Optional[datetime] = None
    valid_until: Optional[datetime] = None
    is_active: bool = True
    properties: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(
        default_factory=datetime.now(datetime.timezone.utc))
    updated_at: datetime = Field(
        default_factory=datetime.now(datetime.timezone.utc))


# ------------------------------------------
# RAW INGESTED RECORD (pre-processing)
# ------------------------------------------

class RawRecord(BaseModel):
    record_id: UUID = Field(default_factory=uuid4)
    source: DataSource
    content_type: str  # e.g. "text/html", "application/json", etc.
    raw_content: str
    url: Optional[str] = None
    language: Optional[str] = None
    collected_at: datetime = Field(
        default_factory=datetime.now(datetime.timezone.utc))
    processing_status: str = "pending"  # pending, processing, done, failed
    processing_attempts: int = 0
    error_message: Optional[str] = None


# ------------------------------------------
# INVESTIGATION & CASE MANAGEMENT
# ------------------------------------------

class InvestigationStatus(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    ON_HOLD = "on_hold"
    CLOSED = "closed"
    ARCHIVED = "archived"


class CasePriority(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class InvestigationCase(BaseModel):
    case_id: UUID = Field(default_factory=uuid4)
    title: str
    description: str
    status: InvestigationStatus = InvestigationStatus.OPEN
    priority: CasePriority = CasePriority.MEDIUM
    assigned_to: Optional[UUID] = None
    created_by: UUID
    # Linked entities relevant to the case
    entity_ids: list[UUID] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    notes: list["InvestigationNote"] = Field(default_factory=list)
    evidence: list["EvidenceItem"] = Field(default_factory=list)
    created_at: datetime = Field(
        default_factory=datetime.now(datetime.timezone.utc))
    updated_at: datetime = Field(
        default_factory=datetime.now(datetime.timezone.utc))
    closed_at: Optional[datetime] = None
    summary: Optional[str] = None


class InvestigationNote(BaseModel):
    note_id: UUID = Field(default_factory=uuid4)
    case_id: UUID
    author_id: UUID
    content: str
    is_pinned: bool = False
    created_at: datetime = Field(
        default_factory=datetime.now(datetime.timezone.utc))
    updated_at: datetime = Field(
        default_factory=datetime.now(datetime.timezone.utc))


class EvidenceItem(BaseModel):
    evidence_id: UUID = Field(default_factory=uuid4)
    case_id: UUID
    entity_id: Optional[UUID] = None
    title: str
    description: Optional[str] = None
    # e.g. "screenshot", "document", "log", etc.
    evidence_type: Optional[str] = None
    url: Optional[str] = None
    s3_key: Optional[str] = None  # Reference to evidence file in S3
    collected_by: UUID
    collected_at: datetime = Field(
        default_factory=datetime.now(datetime.timezone.utc))
    is_verified: bool = False


# ------------------------------------------
# Watchlist & Alerts
# ------------------------------------------

class WatchlistItem(BaseModel):
    item_id: UUID = Field(default_factory=uuid4)
    owner_id: UUID
    name: str
    watch_type: str  # entity, keyword, domain, pattern, etc.
    watch_value: str
    entity_id: Optional[UUID] = None
    is_active: bool = True
    # e.g. new_connection, mention, change.
    alert_on: list[str] = Field(default_factory=list)
    created_at: datetime = Field(
        default_factory=datetime.now(datetime.timezone.utc))
    updated_at: datetime = Field(
        default_factory=datetime.now(datetime.timezone.utc))


class Alert(BaseModel):
    alert_id: UUID = Field(default_factory=uuid4)
    watchlist_item_id: UUID
    owner_id: UUID
    alert_type: str
    title: str
    description: str
    severity: RiskLevel
    entity_ids: list[UUID] = Field(default_factory=list)
    is_read: bool = False
    is_dismissed: bool = False
    triggered_at: datetime = Field(
        default_factory=datetime.now(datetime.timezone.utc))
    data: dict[str, Any] = Field(default_factory=dict)


# ------------------------------------------
# AI ANALYSIS OUTPUT
# ------------------------------------------

class AIAnalysisResult(BaseModel):
    analysis_id: UUID = Field(default_factory=uuid4)
    # summarization, risk_scoring, pattern_detection, path_explanation.
    analysis_type: str
    entity_ids: list[UUID] = Field(default_factory=list)
    input_prompt: str
    result: str
    confidence: float = Field(ge=0.0, le=1.0)
    model_used: str
    tokens_used: int = 0
    created_at: datetime = Field(
        default_factory=datetime.now(datetime.timezone.utc))
    metadata: dict[str, Any] = Field(default_factory=dict)
