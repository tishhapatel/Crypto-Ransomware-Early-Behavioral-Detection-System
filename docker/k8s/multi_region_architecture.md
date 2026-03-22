# Tier-8 EDR: Multi-Region Active-Active Architecture

## Global Failover & Resilience (Gap 3)
To ensure the Tier-8 platform guarantees five-nines (99.999%) availability during complete region outages (e.g., AWS us-east-1 goes down), we implement a multi-region Active-Active architecture.

### 1. Global Ingress Routing (AWS Route 53 / Cloudflare)
Endpoints resolve the API domain (`api.edr.example.com`) which uses Latency-Based Routing with automated health checks.
- If `us-east-1` ELB fails health checks, DNS automatically fails over to `eu-west-1` ELB within 30 seconds.
- Endpoint agents buffer telemetry locally (via `offline_engine.py`) during the 30-second TTL flip.

### 2. Elasticsearch Cross-Cluster Replication (CCR)
- A dedicated Hot cluster runs in `us-east-1` and another in `eu-west-1`.
- CCR handles asynchronous uni/bi-directional replication of critical Threat Intel and Alert indices between regions.
- Raw telemetry (ETW) is **NOT** replicated across regions to save costs; it is stored locally in the region that ingested it. SOC analysts can query both regions simultaneously via Cross-Cluster Search (CCS).

### 3. Redis / Kafka Geo-Replication
- Redis Enterprise active-active geo-distribution guarantees that session states, blast-radius counters, and ML models are identical globally. 

### Disaster Recovery Playbook
If a primary region fails:
1. Load balancer drops the region. Agent traffic routes to the secondary ELB.
2. The secondary Kubernetes cluster auto-scales linearly (HPA) to absorb the new endpoint connections.
3. Once the primary region recovers, agents organically fall back via DNS TTL. 
