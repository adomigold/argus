// =====================================================================
// ARGUS PLATFORM - Neo4j Graph Schema
// =====================================================================
// Run this in Neo4j Browser or via cypher-shell to initialize the schema

// ─────────────────────────────────────────────
// CONSTRAINTS (enforce uniqueness + indexing)
// ─────────────────────────────────────────────

CREATE CONSTRAINT entity_id_unique IF NOT EXISTS
    FOR (e:Entity) REQUIRE e.entity_id IS UNIQUE;

CREATE CONSTRAINT person_id_unique IF NOT EXISTS
    FOR (p:Person) REQUIRE p.entity_id IS UNIQUE;

CREATE CONSTRAINT org_id_unique IF NOT EXISTS
    FOR (o:Organization) REQUIRE o.entity_id IS UNIQUE;

CREATE CONSTRAINT domain_id_unique IF NOT EXISTS
    FOR (d:Domain) REQUIRE d.entity_id IS UNIQUE;

CREATE CONSTRAINT email_id_unique IF NOT EXISTS
    FOR (e:Email) REQUIRE e.entity_id IS UNIQUE;

CREATE CONSTRAINT ip_id_unique IF NOT EXISTS
    FOR (i:IPAddress) REQUIRE i.entity_id IS UNIQUE;

CREATE CONSTRAINT account_id_unique IF NOT EXISTS
    FOR (a:Account) REQUIRE a.entity_id IS UNIQUE;

// ─────────────────────────────────────────────
// INDEXES
// ─────────────────────────────────────────────

CREATE INDEX entity_label_idx IF NOT EXISTS FOR (e:Entity) ON (e.label);
CREATE INDEX entity_tenant_idx IF NOT EXISTS FOR (e:Entity) ON (e.tenant_id);
CREATE INDEX entity_type_idx IF NOT EXISTS FOR (e:Entity) ON (e.entity_type);
CREATE INDEX entity_risk_idx IF NOT EXISTS FOR (e:Entity) ON (e.risk_score);
CREATE INDEX person_name_idx IF NOT EXISTS FOR (p:Person) ON (p.full_name);
CREATE INDEX domain_name_idx IF NOT EXISTS FOR (d:Domain) ON (d.domain);
CREATE INDEX email_addr_idx IF NOT EXISTS FOR (e:Email) ON (e.address);
CREATE INDEX ip_addr_idx IF NOT EXISTS FOR (i:IPAddress) ON (i.address);

// Full-text indexes
CREATE FULLTEXT INDEX entity_fulltext_idx IF NOT EXISTS
    FOR (e:Entity) ON EACH [e.label, e.bio, e.description];

// ─────────────────────────────────────────────
// SAMPLE GRAPH QUERIES
// ─────────────────────────────────────────────

// Find all entities connected to a person within 2 hops:
// MATCH (p:Person {entity_id: $id})-[r*1..2]-(connected)
// RETURN p, r, connected LIMIT 100

// Find shortest path between two entities:
// MATCH path = shortestPath((a:Entity {entity_id: $id1})-[*..10]-(b:Entity {entity_id: $id2}))
// RETURN path

// Find all entities created in last 30 days with high risk:
// MATCH (e:Entity)
// WHERE e.created_at > datetime() - duration({days: 30})
//   AND e.risk_score > 70
// RETURN e ORDER BY e.risk_score DESC

// Community detection (PageRank):
// CALL gds.pageRank.stream('entity-graph')
// YIELD nodeId, score
// RETURN gds.util.asNode(nodeId).label AS name, score
// ORDER BY score DESC LIMIT 20

// ─────────────────────────────────────────────
// NODE PROPERTY TEMPLATES
// ─────────────────────────────────────────────

// All nodes have these base properties:
//   entity_id: UUID (string)
//   tenant_id: UUID (string)
//   entity_type: string
//   label: string
//   confidence: float [0,1]
//   risk_score: float [0,100]
//   risk_level: string
//   tags: [string]
//   is_suppressed: boolean
//   created_at: datetime
//   updated_at: datetime
//   first_seen: datetime
//   last_seen: datetime

// All edges have these base properties:
//   edge_id: UUID (string)
//   confidence: float [0,1]
//   weight: float [0,1]
//   valid_from: datetime
//   valid_until: datetime
//   is_active: boolean
//   source_names: [string]
//   created_at: datetime

// ─────────────────────────────────────────────
// GDS GRAPH PROJECTIONS
// ─────────────────────────────────────────────

// Create in-memory graph projection for analytics:
// CALL gds.graph.project(
//   'entity-graph',
//   ['Person', 'Organization', 'Domain', 'Email', 'IPAddress', 'Account'],
//   {
//     OWNS: {orientation: 'UNDIRECTED'},
//     WORKS_AT: {orientation: 'UNDIRECTED'},
//     MENTIONED_IN: {orientation: 'UNDIRECTED'},
//     COMMUNICATES_WITH: {orientation: 'UNDIRECTED'},
//     HOSTS: {orientation: 'UNDIRECTED'},
//     RELATED_TO: {orientation: 'UNDIRECTED'}
//   },
//   {nodeProperties: ['risk_score', 'confidence']}
// )
